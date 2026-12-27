package org.linkja.hashing;

import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVPrinter;
import org.linkja.core.EncryptedHashFileMetadata;
import org.linkja.core.LinkjaException;
import org.linkja.crypto.Library;
import org.linkja.hashing.steps.HashingStep;

import java.io.BufferedOutputStream;
import java.io.BufferedWriter;
import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.nio.channels.Channels;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Writes one run to 4 files in the output folder: the hash file (format v1), its .meta file, the crosswalk and the
 * invalid data file. The file names hold the site ID, the project ID and the run time. One object serves one run at a
 * time.
 */
public class FileOutputSink implements HashingOutputSink {
  /** Opens one new output file. */
  interface OutputOpener {
    OutputStream open(Path path) throws IOException;
  }

  /** A call that makes or reverts the secure form of one hash value. */
  interface SecureHashCall {
    String apply(String hash, byte[] sessionKey, String rowId, String columnId);
  }

  // Open options of the output files: a run fails, and does not change the file, when a file of that name is there.
  private static final Set<OpenOption> NEW_FILE = Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);

  // The files hold patient data, so only the user who runs the program can read or write them (mode 0600).
  private static final FileAttribute<?> OWNER_ONLY =
    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"));

  private static final DateTimeFormatter FILE_TIMESTAMP_FORMATTER =
    DateTimeFormatter.ofPattern("yyyyMMddHHmmss", Locale.ROOT);

  // A spreadsheet program can read a cell that starts with one of these characters as a formula.
  private static final String FORMULA_START = "=+-@\t\r";

  private final Path outputDirectory;
  private final File rsaPublicKey;
  private final HashFileSidecar sidecar;
  private final OutputOpener opener;
  private final SecureHashCall secureHashCall;
  private final SecureHashCall revertHashCall;

  // Each output file is opened only if it is not there yet, so every file in createdPaths is this run's own. If the
  // run does not finish, abort closes the files and removes those files, so a partial file is never taken for a
  // finished one.
  private final List<Path> createdPaths = new ArrayList<>();
  private Path hashPath;
  private BufferedOutputStream hashStream;
  private BufferedWriter crosswalkWriter;
  private BufferedWriter invalidDataWriter;
  private OutputStream sidecarStream;
  private CSVPrinter crosswalkPrinter;
  private CSVPrinter invalidDataPrinter;
  private byte[] sessionKey;
  private EncryptedHashFileMetadata metadata;

  /**
   * @param outputDirectory The folder that gets the 4 files
   * @param rsaPublicKey The public key of the aggregator, which encrypts the session key of the hash file
   * @param sidecar Makes the text of the .meta file. It is not null, so each hash file gets a .meta file.
   */
  public FileOutputSink(Path outputDirectory, File rsaPublicKey, HashFileSidecar sidecar) {
    this(outputDirectory, rsaPublicKey, sidecar, FileOutputSink::openNewFile, Library::createSecureHash,
      Library::revertSecureHash);
  }

  /** As above, with the file and crypto calls of the caller, so that Engine can let a test replace them. */
  FileOutputSink(Path outputDirectory, File rsaPublicKey, HashFileSidecar sidecar, OutputOpener opener,
                 SecureHashCall secureHashCall, SecureHashCall revertHashCall) {
    this.outputDirectory = outputDirectory;
    this.rsaPublicKey = rsaPublicKey;
    this.sidecar = Objects.requireNonNull(sidecar, "sidecar");
    this.opener = opener;
    this.secureHashCall = secureHashCall;
    this.revertHashCall = revertHashCall;
  }

  /**
   * Makes a file and opens it for writing. It fails when a file of that name is there. On Linux and macOS, the call
   * that makes the file also makes it owner-only, so no other user can open it before the permissions are set. Windows
   * has no POSIX permissions and refuses them with an error, so there the file gets the access rules of its folder.
   */
  static OutputStream openNewFile(Path path) throws IOException {
    boolean posix = path.getFileSystem().supportedFileAttributeViews().contains("posix");
    FileAttribute<?>[] attributes = posix ? new FileAttribute<?>[] { OWNER_ONLY } : new FileAttribute<?>[0];
    return Channels.newOutputStream(Files.newByteChannel(path, NEW_FILE, attributes));
  }

  @Override
  public void open(String siteId, String projectId, LocalDateTime runTime) throws IOException, LinkjaException {
    // Forget the earlier run first, so that a failure of this run never removes the files of that run.
    reset();
    createdPaths.clear();
    OutputFileName.checkId("site ID", siteId);
    OutputFileName.checkId("project ID", projectId);

    // Open up our output streams for hash results, crosswalks, invalid results and the .meta file. The .meta file gets
    // its text in finish. It opens here so that a file of that name stops the run before the hashing starts.
    String fileTimestamp = runTime.format(FILE_TIMESTAMP_FORMATTER);
    this.hashPath = OutputFileName.resolve(this.outputDirectory,
            String.format("hashes_%s_%s_%s.enc", siteId, projectId, fileTimestamp));
    Path crosswalkPath = OutputFileName.resolve(this.outputDirectory,
            String.format("DONOTSEND_crosswalk_%s_%s_%s.csv", siteId, projectId, fileTimestamp));
    Path invalidDataPath = OutputFileName.resolve(this.outputDirectory,
            String.format("DONOTSEND_invaliddata_%s_%s_%s.csv", siteId, projectId, fileTimestamp));
    Path sidecarPath = OutputFileName.resolve(this.outputDirectory,
            this.hashPath.getFileName() + HashFileSidecar.FILE_SUFFIX);

    try {
      this.hashStream = new BufferedOutputStream(this.opener.open(this.hashPath));
      createdPaths.add(this.hashPath);
      this.crosswalkWriter = openWriter(crosswalkPath);
      createdPaths.add(crosswalkPath);
      this.invalidDataWriter = openWriter(invalidDataPath);
      createdPaths.add(invalidDataPath);
      this.sidecarStream = this.opener.open(sidecarPath);
      createdPaths.add(sidecarPath);
    } catch (FileAlreadyExistsException exc) {
      throw new LinkjaException(String.format("The output file %s is already there. Move it out of the output folder, and run again.", exc.getFile()));
    }
    this.crosswalkPrinter = createCrosswalkPrinter(this.crosswalkWriter);
    this.invalidDataPrinter = createInvalidDataPrinter(this.invalidDataWriter);

    this.sessionKey = Library.generateKey(Engine.SESSION_KEY_LENGTH);
    this.metadata = initializeHashStream(siteId, projectId);
  }

  @Override
  public void writeHashedRow(long rowIndex, String patientId, String[] plainHashes) throws IOException {
    String rowIdString = Long.toString(rowIndex);

    String securePidHash = getSecureHashString(plainHashes[0], rowIdString, "1");
    String auditablePidHash = this.revertHashCall.apply(securePidHash, this.sessionKey, rowIdString, "1").toUpperCase(Locale.ROOT);
    this.crosswalkPrinter.printRecord(patientId, auditablePidHash);

    this.hashStream.write(securePidHash.getBytes());
    // The column IDs of the hash file start at 1, and column 1 is the patient ID hash above.
    for (int index = 1; index < plainHashes.length; index++) {
      this.hashStream.write(getSecureHash(plainHashes[index], rowIdString, Integer.toString(index + 1)));
    }
  }

  @Override
  public void writeInvalidRow(long rowNumber, String patientId, String firstName, String lastName, String dateOfBirth,
                              String ssn, String errorDescription) throws IOException {
    String errors = errorDescription == null ? null : errorDescription.replaceAll("\r\n", "|");
    this.invalidDataPrinter.printRecord(rowNumber, asText(patientId), asText(firstName), asText(lastName),
      asText(dateOfBirth), asText(ssn), asText(errors));
  }

  /** Puts a single quote before a value that starts a formula, so that a spreadsheet program shows it as text. */
  private static String asText(String value) {
    boolean formula = value != null && !value.isEmpty() && FORMULA_START.indexOf(value.charAt(0)) >= 0;
    return formula ? "'" + value : value;
  }

  @Override
  public void finish(int totalHashedRows) throws IOException, LinkjaException {
    closeWriters();

    // Everything worked out okay.  Because it isn't until the end that we know the total number of rows written,
    // this is where we need to update the metadata in our output file to include the total number of rows.
    this.metadata.setNumHashRows(totalHashedRows);
    this.metadata.writeUpdatedNumHashRows(this.hashPath.toFile());

    // The hash file is final now, so its checksum goes into the .meta file.
    this.sidecarStream.write(this.sidecar.format(this.hashPath));
    this.sidecarStream.close();
    this.sidecarStream = null;
  }

  /**
   * Close the output files of a run that did not finish, and remove the ones the run made. Each file is closed and
   * removed on its own, so one failure does not stop the others. When the run stopped on an error, a failure here is
   * added to that error as a suppressed exception, so it does not hide it. Otherwise the first failure is thrown.
   */
  @Override
  public void abort(Throwable failure) throws IOException {
    IOException problem = null;
    // Each close writes the last bytes of its buffer, and that write fails on an interrupted thread. So clear the
    // interrupt while the files close, and set it again for the caller.
    boolean interrupted = Thread.interrupted();
    try {
      for (Closeable file : new Closeable[] { this.hashStream, this.crosswalkWriter, this.invalidDataWriter,
          this.sidecarStream }) {
        try {
          if (file != null) {
            file.close();
          }
        } catch (IOException exc) {
          problem = addProblem(problem, exc, failure);
        }
      }
    } finally {
      if (interrupted) {
        Thread.currentThread().interrupt();
      }
    }
    for (Path path : createdPaths) {
      try {
        Files.deleteIfExists(path);
      } catch (IOException exc) {
        problem = addProblem(problem, exc, failure);
      }
    }
    createdPaths.clear();
    reset();
    if (problem != null) {
      throw problem;
    }
  }

  /** Drops the streams and the key material of the earlier run. */
  private void reset() {
    this.hashPath = null;
    this.hashStream = null;
    this.crosswalkWriter = null;
    this.invalidDataWriter = null;
    this.sidecarStream = null;
    this.crosswalkPrinter = null;
    this.invalidDataPrinter = null;
    this.sessionKey = null;
    this.metadata = null;
  }

  /** Adds exc to failure when there is one (and returns null), else to problem. Returns the problem to throw. */
  private static IOException addProblem(IOException problem, IOException exc, Throwable failure) {
    if (failure != null) {
      failure.addSuppressed(exc);
      return null;
    }
    if (problem == null) {
      return exc;
    }
    problem.addSuppressed(exc);
    return problem;
  }

  /**
   * Helper method to attempt closing all of our file writers
   * @throws IOException
   */
  private void closeWriters() throws IOException {
    if (this.hashStream != null) {
      this.hashStream.flush();
      this.hashStream.close();
      this.hashStream = null;
    }

    if (this.crosswalkWriter != null) {
      this.crosswalkWriter.close();
      this.crosswalkWriter = null;
    }

    if (this.invalidDataWriter != null) {
      this.invalidDataWriter.close();
      this.invalidDataWriter = null;
    }
  }

  /** A UTF-8 writer on the opened file. It encodes text the same way as the writer of Files.newBufferedWriter. */
  private BufferedWriter openWriter(Path path) throws IOException {
    return new BufferedWriter(new OutputStreamWriter(this.opener.open(path), StandardCharsets.UTF_8.newEncoder()));
  }

  /**
   * Makes the header of the hash file and writes it to the hash stream. The row count in it is 0 until finish.
   * @return The metadata of the header, which finish uses to write the row count
   * @throws IOException
   */
  private EncryptedHashFileMetadata initializeHashStream(String siteId, String projectId) throws IOException, LinkjaException {
    EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata(siteId, projectId, HASH_COLUMN_COUNT, 0, this.sessionKey, Library.getLibrarySignature());
    metadata.write(this.hashStream, this.rsaPublicKey);
    return metadata;
  }

  /**
   * Creates a CSVPrinter object to be used for creating our crosswalk data
   * @param writer
   * @return
   * @throws IOException
   */
  private CSVPrinter createCrosswalkPrinter(BufferedWriter writer) throws IOException {
    CSVFormat format = CSVFormat.DEFAULT.builder()
      .setHeader(Engine.PATIENT_ID_FIELD, HashingStep.PIDHASH_FIELD)
      .get();
    return new CSVPrinter(writer, format);
  }

  /**
   * Creates a CSVPrinter object to be used for creating our invalid data file
   * @param writer
   * @return
   * @throws IOException
   */
  private CSVPrinter createInvalidDataPrinter(BufferedWriter writer) throws IOException {
    CSVFormat format = CSVFormat.DEFAULT.builder()
      .setHeader(
        Engine.INVALID_DATA_ROW_NUMBER_FIELD,
        Engine.PATIENT_ID_FIELD,
        Engine.FIRST_NAME_FIELD,
        Engine.LAST_NAME_FIELD,
        Engine.DATE_OF_BIRTH_FIELD,
        Engine.SOCIAL_SECURITY_NUMBER,
        Engine.INVALID_DATA_ERROR_DESCRIPTION_FIELD
      )
      .get();
    return new CSVPrinter(writer, format);
  }

  /**
   * Create our secured (pseudo-encrypted) hash given the current hash string and the position
   * of the hash in the output file.
   * @param hash
   * @param rowId
   * @param columnId
   * @return
   */
  private String getSecureHashString(String hash, String rowId, String columnId) {
    if (hash == null || hash.isEmpty()) {
      return "";
    }

    return this.secureHashCall.apply(hash, this.sessionKey, rowId, columnId).toUpperCase(Locale.ROOT);
  }

  private byte[] getSecureHash(String hash, String rowId, String columnId) {
    if (hash == null || hash.isEmpty()) {
      return new byte[64];
    }

    return this.secureHashCall.apply(hash, this.sessionKey, rowId, columnId).toUpperCase(Locale.ROOT).getBytes();
  }
}
