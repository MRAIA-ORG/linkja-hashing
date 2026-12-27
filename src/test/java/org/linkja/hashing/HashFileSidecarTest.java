package org.linkja.hashing;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** The .meta file: the version, the settings and the checksum of one hash file. All data is synthetic. */
class HashFileSidecarTest {
  private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-01-02T03:04:05Z"), ZoneOffset.UTC);
  private static final String HASH_FILE = "hashes_site1_project1_20260102030405.enc";
  private static final ReferenceLists LISTS = new ReferenceLists(Map.of("dob", "date_of_birth"),
    List.of("MR ", "DR "), List.of(" JR", " \u00c9"), Map.of("TEST", "contains", "BABY", "exact"),
    Map.of("patient_id", "01", "first_name", "02"));

  /** A sidecar with the default settings, for a test that only needs an output sink. */
  static HashFileSidecar defaultSidecar() throws Exception {
    return new HashFileSidecar(null, new EngineParameters(), ReferenceLists.loadDefaults());
  }

  /**
   * The digests come from Python hashlib, not from this program. The site ID "a=b#c" and the version have characters
   * that a Properties file must escape, and the version has one that is not ASCII.
   */
  @Test
  void format_KnownSettings_GivesExactText(@TempDir Path dir) throws Exception {
    Path hashFile = Files.writeString(dir.resolve("hashes_a=b#c_project1_20260102030405.enc"), "abc");
    EngineParameters parameters = new EngineParameters();
    parameters.setRecordExclusionMode(EngineParameters.RecordExclusionMode.GenerateExclusions);
    parameters.setRunNormalizationStep(false);

    byte[] text = new HashFileSidecar("1.2.3-\u00fc\\1", parameters, LISTS).format(hashFile);

    assertEquals("""
      field_ids_sha256=45b7d1a37cc3482e8d37eca593c1640177fa54d0ba263aa01dd7a18ddfc535ed
      generic_names_sha256=26e946ae7ab724ae387dc1f6318627b72ffacf813875416ba272bb71ea2d4d32
      hash_file_format_version=1
      hash_file_name=hashes_a\\=b\\#c_project1_20260102030405.enc
      hash_file_sha256=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
      prefixes_sha256=baa0e1b9a19ae2a2f52a5ca1c0272a2ee97e9b4d390a6d12c886a27a5cd1267f
      record_exclusion_mode=GenerateExclusions
      run_normalization_step=false
      settings_lists_sha256=95fa80eabab309b35e73a751613ccee0aede52e0bf126e63931453dcb5e49216
      sidecar_version=1
      suffixes_sha256=2a7d694e6afd16de8ca34cecb77ffeab0c115b739e7ca919d1b6ce7253db1c7a
      tool_name=linkja-hashing
      tool_version=1.2.3-\u00fc\\\\1
      """, new String(text, StandardCharsets.UTF_8));
    Properties readBack = parse(text);
    assertEquals(hashFile.getFileName().toString(), readBack.getProperty("hash_file_name"));
    assertEquals("1.2.3-\u00fc\\1", readBack.getProperty("tool_version"));
  }

  @ParameterizedTest
  @NullSource
  @ValueSource(strings = { "", " " })
  void format_NoVersion_GivesUnpackaged(String version, @TempDir Path dir) throws Exception {
    Path hashFile = Files.writeString(dir.resolve(HASH_FILE), "abc");
    byte[] text = new HashFileSidecar(version, new EngineParameters(), LISTS).format(hashFile);
    assertEquals("unpackaged", parse(text).getProperty("tool_version"));
  }

  /** Java reads line.separator one time, when it starts. So only a new process can show the CRLF of Windows. */
  @Test
  void format_CrlfLineSeparator_GivesSameBytes(@TempDir Path dir) throws Exception {
    Path hashFile = Files.writeString(dir.resolve(HASH_FILE), "abc");
    Path result = dir.resolve("crlf.meta");

    Process process = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
      "-Dline.separator=\r\n", "-cp", System.getProperty("java.class.path"), CrlfMain.class.getName(),
      hashFile.toString(), result.toString())
      .redirectErrorStream(true).start();
    String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    assertTrue(process.waitFor(60, TimeUnit.SECONDS), output);

    assertEquals(0, process.exitValue(), output);
    String text = Files.readString(result);
    assertFalse(text.contains("\r"), text);
    assertEquals(new String(defaultSidecar().format(hashFile), StandardCharsets.UTF_8), text);
  }

  /** Writes the text for the hash file args[0] to the file args[1]. It fails when the line separator is not CRLF. */
  static class CrlfMain {
    public static void main(String[] args) throws Exception {
      if (!System.lineSeparator().equals("\r\n")) {
        throw new IllegalStateException("The line separator is not CRLF");
      }
      Files.write(Path.of(args[1]), defaultSidecar().format(Path.of(args[0])));
    }
  }

  @Test
  void settingsDigest_ChangesOnlyForSettingsThatChangeHashes(@TempDir Path dir) throws Exception {
    Path hashFile = Files.writeString(dir.resolve(HASH_FILE), "abc");
    String base = settingsDigest(hashFile, new EngineParameters(), LISTS);

    EngineParameters exclusions = new EngineParameters();
    exclusions.setRecordExclusionMode(EngineParameters.RecordExclusionMode.ExclusionsIncluded);
    EngineParameters noNormalization = new EngineParameters();
    noNormalization.setRunNormalizationStep(false);
    Set<String> digests = new HashSet<>(List.of(base, settingsDigest(hashFile, exclusions, LISTS),
      settingsDigest(hashFile, noNormalization, LISTS)));
    List<ReferenceLists> changedLists = List.of(
      lists(List.of("DR ", "MR "), LISTS.suffixes(), LISTS.genericNames(), LISTS.fieldIds()),  // Only the order
      lists(LISTS.prefixes(), List.of(" JR"), LISTS.genericNames(), LISTS.fieldIds()),
      lists(LISTS.prefixes(), LISTS.suffixes(), Map.of("TEST", "exact", "BABY", "exact"), LISTS.fieldIds()),
      lists(LISTS.prefixes(), LISTS.suffixes(), LISTS.genericNames(), Map.of("patient_id", "01", "first_name", "03")));
    for (ReferenceLists changed : changedLists) {
      digests.add(settingsDigest(hashFile, new EngineParameters(), changed));
    }
    assertEquals(3 + changedLists.size(), digests.size(), "Each change gives a new digest");

    EngineParameters siteSettings = new EngineParameters();
    siteSettings.setNumWorkerThreads(7);
    siteSettings.setBatchSize(500);
    siteSettings.setDelimiter('|');
    siteSettings.setDateFormat("uuuu/MM/dd");
    siteSettings.setMinSaltLength(40);
    siteSettings.setColumnMap(Map.of("patient_id", "PAT_ID"));
    ReferenceLists otherHeaders = new ReferenceLists(Map.of("birthdate", "date_of_birth"), LISTS.prefixes(),
      LISTS.suffixes(), LISTS.genericNames(), LISTS.fieldIds());
    assertEquals(base, settingsDigest(hashFile, siteSettings, otherHeaders));
  }

  @Test
  void run_Succeeds_SidecarMatchesFinalHashFile(@TempDir Path dir) throws Exception {
    Path outputDir = Files.createDirectory(dir.resolve("out"));
    HashParameters hashParameters = EngineRunTest.createHashParameters();
    EngineParameters parameters = EngineRunTest.runParameters(dir, outputDir);
    engine(parameters, hashParameters, null).run();

    Path hashFile = outputDir.resolve(HASH_FILE);
    byte[] bytes = Files.readAllBytes(hashFile);
    String text = Files.readString(outputDir.resolve(HASH_FILE + ".meta"));
    Properties values = parse(text.getBytes(StandardCharsets.UTF_8));
    assertEquals(13, values.size());
    assertEquals(HASH_FILE, values.getProperty("hash_file_name"));
    assertEquals("unpackaged", values.getProperty("tool_version"));
    assertEquals(sha256(bytes), values.getProperty("hash_file_sha256"));
    assertArrayEquals(defaultSidecar().format(hashFile), text.getBytes(StandardCharsets.UTF_8));

    bytes[bytes.length - 1] ^= 1;
    Path damaged = Files.write(dir.resolve(HASH_FILE), bytes);
    assertNotEquals(values.getProperty("hash_file_sha256"),
      parse(defaultSidecar().format(damaged)).getProperty("hash_file_sha256"));

    LocalDate privateDate = hashParameters.getPrivateDate();
    for (String secret : List.of(hashParameters.getPrivateSalt(), hashParameters.getProjectSalt(),
      privateDate.toString(), privateDate.format(EngineParameters.PrivateDateFormatter),
      dir.getFileName().toString(), "P001", "Alice", "Example")) {
      assertFalse(text.contains(secret), secret);
    }
  }

  /** The write and the close of the .meta file are the last steps of finish. A run that fails there leaves no file. */
  @ParameterizedTest
  @ValueSource(strings = { "write", "close" })
  void run_SidecarWriteFails_RemovesAllFiles(String failingCall, @TempDir Path dir) throws Exception {
    Path outputDir = Files.createDirectory(dir.resolve("out"));
    EngineParameters parameters = EngineRunTest.runParameters(dir, outputDir);
    Engine engine = engine(parameters, EngineRunTest.createHashParameters(), failingCall);

    IOException exc = assertThrows(IOException.class, engine::run);

    assertEquals("sidecar " + failingCall + " failed", exc.getMessage());
    assertEquals(Set.of(), EngineRunTest.listFiles(outputDir));
  }

  @Test
  void fileOutputSink_NoSidecar_IsRefused(@TempDir Path dir) {
    assertThrows(NullPointerException.class, () -> new FileOutputSink(dir, null, null));
  }

  /** An engine with no secure hash step. Each "write" or "close" of the .meta file throws, or none when it is null. */
  private static Engine engine(EngineParameters parameters, HashParameters hashParameters, String failingCall) {
    return new Engine(parameters, hashParameters, null, CLOCK) {
      @Override
      String createSecureHash(String hash, byte[] sessionKey, String rowId, String columnId) {
        return hash;
      }

      @Override
      String revertSecureHash(String secureHash, byte[] sessionKey, String rowId, String columnId) {
        return secureHash;
      }

      @Override
      OutputStream openOutput(Path path) throws IOException {
        OutputStream file = super.openOutput(path);
        if (failingCall == null || !path.toString().endsWith(".meta")) {
          return file;
        }
        return new FilterOutputStream(file) {
          @Override
          public void write(byte[] bytes, int offset, int length) throws IOException {
            if (failingCall.equals("write")) {
              throw new IOException("sidecar write failed");
            }
            super.write(bytes, offset, length);
          }

          @Override
          public void close() throws IOException {
            super.close();
            if (failingCall.equals("close")) {
              throw new IOException("sidecar close failed");
            }
          }
        };
      }
    };
  }

  private static ReferenceLists lists(List<String> prefixes, List<String> suffixes, Map<String, String> genericNames,
                                      Map<String, String> fieldIds) {
    return new ReferenceLists(LISTS.canonicalHeaderNames(), prefixes, suffixes, genericNames, fieldIds);
  }

  private static String settingsDigest(Path hashFile, EngineParameters parameters, ReferenceLists lists)
      throws Exception {
    return parse(new HashFileSidecar("1.2.3", parameters, lists).format(hashFile)).getProperty("settings_lists_sha256");
  }

  private static Properties parse(byte[] text) throws Exception {
    Properties values = new Properties();
    values.load(new StringReader(new String(text, StandardCharsets.UTF_8)));
    return values;
  }

  private static String sha256(byte[] bytes) throws Exception {
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
  }
}
