package org.linkja.hashing;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.linkja.hashing.steps.NameContentStep;

import java.io.StringReader;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * A title or a suffix is not a name. A row whose first or last name has no other letter must not get hash values,
 * because all such rows with the same other name and birth date get the same ones. All data is synthetic.
 */
class NameContentTest {
  private static final String REASON = "The following fields have no letters other than a title or a suffix: ";

  @ParameterizedTest
  @ValueSource(strings = { "MR. 12345", "Dr. ???", "12 Jr.", "Mrs. \u738b\u82b3" })
  void firstNameWithoutLetters_IsRejectedWithItsOriginalText(String name) throws Exception {
    DataRow row = process(name, "Smith", true);
    assertEquals(REASON + "First Name", row.getInvalidReason());
    assertEquals(name, row.get(Engine.FIRST_NAME_FIELD));
    assertEquals("01/15/1980", row.get(Engine.DATE_OF_BIRTH_FIELD));
  }

  @ParameterizedTest
  @ValueSource(strings = { "MR. 12345", "Dr. ???", "12 Jr." })
  void lastNameWithoutLetters_IsRejected(String name) throws Exception {
    assertEquals(REASON + "Last Name", process("Mary", name, true).getInvalidReason());
  }

  @Test
  void bothNamesWithoutLetters_AreNamedInOneReason() throws Exception {
    assertEquals(REASON + "First Name, Last Name", process("MR. 1", "DR. 2", true).getInvalidReason());
  }

  /** A missing name has no letters. In a run, ValidationFilterStep rejects such a row first. */
  @Test
  void missingNames_AreRejected() {
    DataRow row = new NameContentStep(List.of(), List.of()).run(new DataRow());
    assertEquals(REASON + "First Name, Last Name", row.getInvalidReason());
  }

  /** The names that a run hashes. A one-letter result is still hashed, as before. */
  @ParameterizedTest
  @CsvSource({ "Mr. John,JOHN", "MR JR,JR", "Mr. J.,J", "A-Ma,A" })
  void nameWithALetter_KeepsItsNormalizedValue(String name, String normalized) throws Exception {
    DataRow row = process(name, "Smith", true);
    assertNull(row.getInvalidReason());
    assertEquals(normalized, row.get(Engine.FIRST_NAME_FIELD));
  }

  /** Without normalization the title stays, and PermuteStep removes the other characters. So the name is not empty. */
  @Test
  void noNormalization_KeepsTheRow() throws Exception {
    DataRow row = process("MR. 12345", "Smith", false);
    assertNull(row.getInvalidReason());
    assertEquals("MR", row.get(Engine.FIRST_NAME_FIELD));
  }

  @Test
  void run_NamesWithoutLetters_WritesOnlyRejectedRows() throws Exception {
    HashingOutputSink sink = mock(HashingOutputSink.class);
    String extract = "patient_id,first_name,last_name,date_of_birth,ssn\n"
      + "P001,MR. 12345,Smith,01/15/1980,234-56-7890\n"
      + "P002,Mary,Dr. ???,01/15/1980,\n";

    HashingReport report = new Engine(new EngineParameters(), EngineRunTest.createHashParameters())
      .run(new StringReader(extract), sink);

    assertEquals(new HashingReport(2, 0, 0, 2), report);
    verify(sink, never()).writeHashedRow(anyLong(), any(), any());
    verify(sink).writeInvalidRow(1, "P001", "MR. 12345", "Smith", "01/15/1980", "234-56-7890", REASON + "First Name");
    verify(sink).writeInvalidRow(2, "P002", "Mary", "Dr. ???", "01/15/1980", "", REASON + "Last Name");
    verify(sink).finish(0);
  }

  private static DataRow process(String firstName, String lastName, boolean normalize) throws Exception {
    DataRow row = new DataRow();
    row.put(Engine.PATIENT_ID_FIELD, "P001");
    row.put(Engine.FIRST_NAME_FIELD, firstName);
    row.put(Engine.LAST_NAME_FIELD, lastName);
    row.put(Engine.DATE_OF_BIRTH_FIELD, "01/15/1980");
    ReferenceLists lists = ReferenceLists.loadDefaults();
    EngineParameters parameters = new EngineParameters();
    return new EngineWorkerThread(List.of(row), normalize, parameters.getRecordExclusionMode(), lists.prefixes(),
      lists.suffixes(), lists.genericNames(), parameters.getDateOfBirthFormatter()).call().get(0);
  }
}
