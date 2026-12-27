package org.linkja.hashing;

import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;
import org.linkja.crypto.Library;
import org.linkja.core.*;

import java.io.*;
import java.net.URISyntaxException;
import java.nio.file.Path;
import java.time.Clock;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.*;

/**
 * Coordinates one hashing run: it reads the input rows, gives batches to the worker threads and sends the results to a
 * HashingOutputSink.
 */
public class Engine {
  public static final int MIN_NUM_FIELDS = 4;

  // Global rules that may be needed across multiple processing steps
  public static final int MIN_NAME_LENGTH = 2;

  public static final int SESSION_KEY_LENGTH = 32;

  // List the canonical names for anticipated fields
  public static final String PATIENT_ID_FIELD = "patient_id";
  public static final String FIRST_NAME_FIELD = "first_name";
  public static final String LAST_NAME_FIELD = "last_name";
  public static final String DATE_OF_BIRTH_FIELD = "date_of_birth";
  public static final String SOCIAL_SECURITY_NUMBER = "social_security_number";
  public static final String EXCLUSION = "exclusion";

  // List other canonical field names, used for output
  public static final String SITE_ID_FIELD = "siteid";
  public static final String PROJECT_ID_FIELD = "projectid";

  // Special fields used for different types of output files
  public static final String INVALID_DATA_ROW_NUMBER_FIELD = "row_number";
  public static final String INVALID_DATA_ERROR_DESCRIPTION_FIELD = "error_description";

  private static final String REQUIRED_COLUMNS_EXCEPTION_MESSAGE = "We require, at a minimum, columns for patient ID, first name, last name, and date of birth.\r\n" +
          "If you have these columns present, please make sure that the column header is specified, and that the column names are in our list of " +
          "recognized values.  Please see the project README for more information.";

  private final EngineParameters parameters;
  private final HashParameters hashParameters;
  private final Clock clock;
  private volatile ReferenceLists referenceLists;
  // Used only by verifyFields() and csvRecordToDataRow(CSVRecord). A run has its own header map.
  private DataHeaderMap patientDataHeaderMap;
  // The report lines of the last completed run() call.
  private ArrayList<String> executionReport = new ArrayList<String>();

  public Engine(EngineParameters parameters, HashParameters hashParameters) {
    this(parameters, hashParameters, null, Clock.systemDefaultZone());
  }

  /**
   * @param parameters The settings of the run
   * @param hashParameters The site, project and salt values
   * @param referenceLists The reference lists, or null to load the bundled lists
   * @param clock The clock that gives the run time in the output file names
   */
  public Engine(EngineParameters parameters, HashParameters hashParameters, ReferenceLists referenceLists, Clock clock) {
    this.parameters = parameters;
    this.hashParameters = hashParameters;
    this.referenceLists = referenceLists;
    this.clock = Objects.requireNonNull(clock, "clock");
    this.patientDataHeaderMap = new DataHeaderMap();
  }

  /**
   * Performs initialization and setup for the Engine.  This assumes that it has been given all of the parameters.
   * This should be called if any parameters change.
   * @throws IOException
   * @throws URISyntaxException
   * @throws LinkjaException
   */
  public void initialize() throws IOException, URISyntaxException, LinkjaException {
    if (this.referenceLists == null) {
      this.referenceLists = ReferenceLists.loadDefaults();
    }
  }

  /**
   * Internal conversion method to take a CSVRecord and convert it to a canonical DataRow structure
   * @param csvRecord The CSVRecord to conver
   * @return A DataRow representing the data
   */
  public DataRow csvRecordToDataRow(CSVRecord csvRecord) {
    return csvRecordToDataRow(csvRecord, this.patientDataHeaderMap);
  }

  private DataRow csvRecordToDataRow(CSVRecord csvRecord, DataHeaderMap headerMap) {
    DataRow row = new DataRow();
    for (DataHeaderMapEntry entry : headerMap.getEntries()) {
      row.put(entry.getCanonicalName() == null ? entry.getOriginalName() : entry.getCanonicalName(),
              csvRecord.get(entry.getOriginalName()));
    }
    row.setRowNumber(csvRecord.getRecordNumber());
    return row;
  }

  /**
   * Run the hashing pipeline, given the current configuration
   * @throws IOException
   * @throws URISyntaxException
   * @throws LinkjaException
   */
  public HashingReport run() throws IOException, URISyntaxException, LinkjaException, InterruptedException {
    try (BufferedReader csvReader = new BufferedReader(new FileReader(parameters.getPatientFile()))) {
      initialize();  // The .meta file needs the reference lists
      HashFileSidecar sidecar = new HashFileSidecar(Engine.class.getPackage().getImplementationVersion(),
        this.parameters, this.referenceLists);
      FileOutputSink sink = new FileOutputSink(parameters.getOutputDirectory(), parameters.getEncryptionKeyFile(),
        sidecar, this::openOutput, this::createSecureHash, this::revertSecureHash);
      HashingReport report = run(csvReader, sink);
      this.executionReport = new ArrayList<>(report.toLines());
      return report;
    }
  }

  /**
   * Run the hashing pipeline on one input, and send the results to a sink. This call keeps all of its run state in
   * local variables, so two calls on one Engine can run at the same time.
   * @param input The patient data in CSV form, with a header line. The caller closes it.
   * @param sink Where the results go. It serves this run only until the call returns.
   * @return The row counts of the completed run
   * @throws IOException
   * @throws URISyntaxException
   * @throws LinkjaException
   */
  public HashingReport run(Reader input, HashingOutputSink sink)
      throws IOException, URISyntaxException, LinkjaException, InterruptedException {
    initialize();
    ReferenceLists lists = this.referenceLists;

    CSVFormat format = CSVFormat.DEFAULT.builder()
      .setHeader()
      .setDelimiter(this.parameters.getDelimiter())
      .get();
    CSVParser parser = CSVParser.parse(withoutByteOrderMark(input), format);
    DataHeaderMap headerMap = new DataHeaderMap();
    headerMap.createFromCSVHeader(parser.getHeaderNames())
      .mergeCanonicalHeaders(lists.canonicalHeaderNames(), this.parameters.getColumnMap());
    verifyFields(headerMap);

    // Because our check for unique patient IDs requires knowing every ID that has been seen, and because our processing
    // steps do not hold state, we are performing this check as we load up our worker queue.
    HashSet<String> uniquePatientIds = new HashSet<>();
    int patientIdIndex = headerMap.findIndexOfCanonicalName(PATIENT_ID_FIELD);

    // Read these values before the output opens, so that abort() runs only after a call to open().
    RowResultWriter rowWriter = new RowResultWriter(this.hashParameters, lists.fieldIds());
    String siteId = this.hashParameters.getSiteId();
    String projectId = this.hashParameters.getProjectId();
    LocalDateTime runTime = LocalDateTime.now(this.clock);

    // Build our thread pool and task queue - these are configured with a set number of threads (that the user can define),
    // and will run such that that number of threads is the total amount of work we have queued up.
    int numThreads = this.parameters.getNumWorkerThreads();
    ExecutorService threadPool = createThreadPool(numThreads);
    ExecutorCompletionService<List<DataRow>> taskQueue = new ExecutorCompletionService<List<DataRow>>(threadPool);

    boolean finished = false;
    Throwable failure = null;

    // Each run has its own tracking counters, so they start at zero.
    int numSubmittedJobs = 0;
    int numInputRows = 0;

    try {
      sink.open(siteId, projectId, runTime);

      int batchSize = this.parameters.getBatchSize();
      ArrayList<DataRow> batch = new ArrayList<DataRow>(batchSize);  // Pre-allocate the memory
      for (CSVRecord csvRecord : parser) {
        String patientId = csvRecord.get(patientIdIndex).trim();
        // If the patient ID is empty, we're not going to track it (that'd be a false error if there are multiple
        // blank fields on different rows).  Note that we're not throwing out the record as invalid at this point.  We
        // probably could, but we're delegating all of that work to our worker steps.
        if (!patientId.equals("")) {
          if (uniquePatientIds.contains(patientId)) {
            threadPool.shutdownNow();
            throw new LinkjaException(String.format("Patient IDs must be unique within the data file.  "
              + "A duplicate Patient ID was found on row %d.", csvRecord.getRecordNumber()));
          }
          uniquePatientIds.add(patientId);
        }

        // We want to get our CSV data into a format that we can better act on within the application.  Load it to the
        // data structure we created for this work.
        DataRow row = csvRecordToDataRow(csvRecord, headerMap);
        batch.add(row);
        numInputRows++;

        // Once we have a batch of work to do, create a new processing task.
        if (batch.size() == batchSize) {
          batch.trimToSize();  // Free up unused space
          taskQueue.submit(createWorker(batch, lists));
          batch.clear();  // The worker thread has its copy, so we can clear ours out to start a new batch
          numSubmittedJobs++;

          System.out.printf("Loaded %d records for hashing\r\n", csvRecord.getRecordNumber());

          // Keep fewer unwritten batches than worker threads, so that memory use stays limited.
          // A problem here throws, so the finally block below stops the work and removes the files.
          rowWriter.processPendingWork(taskQueue, sink, numSubmittedJobs, numThreads - 1);
        }
      }

      // If we have a partial batch that was filled, make sure it gets submitted to the work queue
      if (batch.size() > 0) {
        batch.trimToSize();
        taskQueue.submit(createWorker(batch, lists));
        numSubmittedJobs++;
      }

      rowWriter.processPendingWork(taskQueue, sink, numSubmittedJobs, 0);
      System.out.println("All jobs have been processed");
      HashingReport report = rowWriter.toReport(numInputRows);
      sink.finish(report.hashedRows());

      threadPool.shutdown();

      // Ensure at this point (as a final sanity check) that all of our submitted jobs have been tracked to completion
      int numCompletedJobs = rowWriter.numCompletedJobs();
      if (numCompletedJobs != numSubmittedJobs) {
        throw new LinkjaException(String.format("We are missing %d jobs - expected %d, tracked %d to completion.",
                (numSubmittedJobs - numCompletedJobs), numSubmittedJobs, numCompletedJobs));
      }
      finished = true;
      return report;
    } catch (Throwable exc) {
      failure = exc;
      throw exc;
    } finally {
      if (!finished) {
        threadPool.shutdownNow();
        sink.abort(failure);
      }
    }
  }

  /**
   * Drops one byte order mark at the start of the input, e.g. from an Excel "CSV UTF-8" file. Do this before the CSV
   * parser: the mark would become part of the first column name, and of its quotes.
   */
  private static Reader withoutByteOrderMark(Reader input) throws IOException {
    PushbackReader reader = new PushbackReader(input);
    int first = reader.read();
    if (first != -1 && first != '\uFEFF') {
      reader.unread(first);
    }
    return reader;
  }

  /** A worker task for one batch of rows. The task takes its own copy of the batch. */
  private EngineWorkerThread createWorker(List<DataRow> batch, ReferenceLists lists) {
    return new EngineWorkerThread(batch, this.parameters.isRunNormalizationStep(),
      this.parameters.getRecordExclusionMode(),
      lists.prefixes(), lists.suffixes(), lists.genericNames(), this.parameters.getDateOfBirthFormatter());
  }

  /**
   * Open one new output file. Package-private so that a test can see when a run closes its files, or make a close fail.
   */
  OutputStream openOutput(Path path) throws IOException {
    return FileOutputSink.openNewFile(path);
  }

  /** The worker thread pool of one run. Package-private so that a test can check that a run shuts it down. */
  ExecutorService createThreadPool(int numThreads) {
    return new ThreadPoolExecutor(numThreads, numThreads, 30, TimeUnit.MINUTES,
            new ArrayBlockingQueue<Runnable>(numThreads), new ThreadPoolExecutor.CallerRunsPolicy());
  }

  /**
   * The two calls below need the secret build of linkja-crypto. They are their own methods so that a test can run
   * the whole engine with the public build, which is the build CI has.
   */
  String createSecureHash(String hash, byte[] sessionKey, String rowId, String columnId) {
    return Library.createSecureHash(hash, sessionKey, rowId, columnId);
  }

  String revertSecureHash(String secureHash, byte[] sessionKey, String rowId, String columnId) {
    return Library.revertSecureHash(secureHash, sessionKey, rowId, columnId);
  }

  /**
   * Ensures that the data fields loaded meet our minimum expectations regarding number of fields, and inclusion of
   * required fields
   * @throws LinkjaException
   */
  public void verifyFields() throws LinkjaException {
    verifyFields(this.patientDataHeaderMap);
  }

  private void verifyFields(DataHeaderMap headerMap) throws LinkjaException {
    if (headerMap == null || headerMap.size() < MIN_NUM_FIELDS) {
      throw new LinkjaException(REQUIRED_COLUMNS_EXCEPTION_MESSAGE);
    }

    if (!headerMap.containsCanonicalColumn(PATIENT_ID_FIELD)
      || !headerMap.containsCanonicalColumn(FIRST_NAME_FIELD)
      || !headerMap.containsCanonicalColumn(LAST_NAME_FIELD)
      || !headerMap.containsCanonicalColumn(DATE_OF_BIRTH_FIELD)) {
      throw new LinkjaException(REQUIRED_COLUMNS_EXCEPTION_MESSAGE);
    }
  }

  public EngineParameters getParameters() {
    return parameters;
  }

  public ArrayList<String> getExecutionReport() {
    return executionReport;
  }
}
