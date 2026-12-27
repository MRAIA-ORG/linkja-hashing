package org.linkja.hashing;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.linkja.core.LinkjaException;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * A patient file can start with a UTF-8 byte order mark (BOM), e.g. a "CSV UTF-8" file from Excel. A run must give the
 * same hash values with and without it. All data is synthetic.
 */
class PatientFileBomTest {
  private static final String BOM = "\uFEFF";
  // Each text needs the header of its first column in front.
  private static final String AFTER_SSN_HEADER = ",patient_id,first_name,last_name,date_of_birth\n"
    + "234-56-7890,P001,Alice,Example,1980-01-15\n"
    + ",P002,Robert,Sample,1975-12-02\n"
    + "987-65-4320,P003,Carol,Testcase,2001-07-30\n";
  private static final String AFTER_PATIENT_ID_HEADER = ",first_name,last_name,date_of_birth,ssn\n"
    + "P001,Alice,Example,1980-01-15,234-56-7890\n"
    + "P002,Robert,Sample,1975-12-02,\n"
    + "P003,Carol,Testcase,2001-07-30,987-65-4320\n";

  @TempDir
  Path dir;

  @ParameterizedTest
  @ValueSource(strings = { "ssn", "\"ssn\"" })
  void run_NoBomSsnFirst_GivesExpectedHashes(String header) throws Exception {
    assertEquals(expectedHashes(), hashes(header + AFTER_SSN_HEADER, null));
  }

  @ParameterizedTest
  @ValueSource(strings = { "ssn", "\"ssn\"" })
  void run_BomSsnFirst_GivesExpectedHashes(String header) throws Exception {
    assertEquals(expectedHashes(), hashes(BOM + header + AFTER_SSN_HEADER, null));
  }

  @ParameterizedTest
  @ValueSource(strings = { "patient_id", "\"patient_id\"" })
  void run_BomPatientIdFirst_GivesExpectedHashes(String header) throws Exception {
    assertEquals(expectedHashes(), hashes(BOM + header + AFTER_PATIENT_ID_HEADER, null));
  }

  @Test
  void run_BomAndColumnMapForFirstColumn_GivesExpectedHashes() throws Exception {
    assertEquals(expectedHashes(), hashes(BOM + "SOC" + AFTER_SSN_HEADER, Map.of("ssn", "SOC")));
  }

  /** The end of the input is not a character, so a file with only a BOM fails in the same way as an empty file. */
  @ParameterizedTest
  @ValueSource(strings = { "", BOM })
  void run_NoHeaderLine_StopsWithMessage(String extract) {
    LinkjaException exc = assertThrows(LinkjaException.class, () -> hashes(extract, null));
    assertEquals("You must load the list of headers before merging in the canonical headers", exc.getMessage());
  }

  /** Runs the engine on a file with this text. Returns the decrypted rows of its hash file, sorted. */
  private List<String> hashes(String extract, Map<String, String> columnMap) throws Exception {
    Path outputDir = Files.createDirectory(dir.resolve("out"));
    EngineParameters parameters = EngineRunTest.runParameters(dir, outputDir, extract);
    parameters.setColumnMap(columnMap);
    // CI has only the public build of the C library, so the secure hash step returns its input.
    new Engine(parameters, EngineRunTest.createHashParameters()) {
      @Override
      String createSecureHash(String hash, byte[] sessionKey, String rowId, String columnId) {
        return hash;
      }

      @Override
      String revertSecureHash(String secureHash, byte[] sessionKey, String rowId, String columnId) {
        return secureHash;
      }
    }.run();
    return RunConfigTest.decryptHashFile(outputDir, dir.resolve("private.pem"));
  }

  /** The expected rows for the three patients above. The hash file has no patient ID, so remove it from each line. */
  private static List<String> expectedHashes() throws Exception {
    return EngineRunTest.expectedHashLines().stream()
      .map(line -> line.substring(line.indexOf(',') + 1)).sorted().toList();
  }
}
