package org.linkja.hashing;

import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * A spreadsheet program reads a cell that starts with =, +, -, @, tab or carriage return as a formula. The invalid data
 * file gets a single quote before such a value. All data is synthetic.
 */
class InvalidDataFormulaTest {
  private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-01-02T03:04:05Z"), ZoneOffset.UTC);
  private static final String CROSSWALK_FILE = "DONOTSEND_crosswalk_site1_project1_20260102030405.csv";
  private static final String INVALID_DATA_FILE = "DONOTSEND_invaliddata_site1_project1_20260102030405.csv";
  private static final String INVALID_DATA_HEADER =
    "row_number,patient_id,first_name,last_name,date_of_birth,social_security_number,error_description\r\n";
  private static final int TEXT_CELLS = 6;

  @Test
  void writeInvalidRow_FormulaStart_GetsSingleQuoteInEachCell(@TempDir Path dir) throws Exception {
    List<String> values = List.of("=1+1", "+1", "-01", "@SUM(A1)", "\t=1", "\r=1", "=", "=\"a\",2");
    String[][] rows = values.stream()
      .map(value -> Collections.nCopies(TEXT_CELLS, value).toArray(new String[0]))
      .toArray(String[][]::new);

    List<CSVRecord> records = parse(writeRows(dir, rows));

    assertEquals(values.size(), records.size());
    for (int index = 0; index < values.size(); index++) {
      List<String> cells = records.get(index).toList();
      assertEquals(Integer.toString(index + 1), cells.get(0));
      assertEquals(Collections.nCopies(TEXT_CELLS, "'" + values.get(index)), cells.subList(1, cells.size()));
    }
  }

  @Test
  void writeInvalidRow_OtherStart_KeepsBytes(@TempDir Path dir) throws Exception {
    String text = writeRows(dir,
      new String[] { "'=1", " =1", "A-1", "", "\"=1\"", "\r\n=1 is bad\r\nb" },
      new String[] { "P001", "Ann=", "O'Neil, Jr", "1/2/2001", "123-45-6789", "a + b" });

    assertEquals(INVALID_DATA_HEADER
      + "1,'=1,\" =1\",A-1,,\"\"\"=1\"\"\",|=1 is bad|b\r\n"
      + "2,P001,Ann=,\"O'Neil, Jr\",1/2/2001,123-45-6789,a + b\r\n", text);
  }

  @Test
  void writeInvalidRow_NullCell_StaysEmpty(@TempDir Path dir) throws Exception {
    assertEquals(INVALID_DATA_HEADER + "1,,,,,,\r\n", writeRows(dir, new String[TEXT_CELLS]));
  }

  @Test
  void run_FormulaValues_ChangeInvalidDataAndNotCrosswalk(@TempDir Path dir) throws Exception {
    Path outputDir = Files.createDirectory(dir.resolve("out"));
    String extract = "patient_id,first_name,last_name,date_of_birth,social_security_number\n"
      + "-7,Alice,Example,1980-01-15,\n"
      + "-8,=1+1,@Sample,+bad-date,-12\n";
    new Engine(EngineRunTest.runParameters(dir, outputDir, extract), EngineRunTest.createHashParameters(), null, CLOCK) {
      @Override
      String createSecureHash(String hash, byte[] sessionKey, String rowId, String columnId) {
        return hash;
      }

      @Override
      String revertSecureHash(String secureHash, byte[] sessionKey, String rowId, String columnId) {
        return secureHash;
      }
    }.run();

    List<CSVRecord> crosswalk = parse(Files.readString(outputDir.resolve(CROSSWALK_FILE)));
    assertEquals(1, crosswalk.size());
    assertEquals("-7", crosswalk.get(0).get("patient_id"));

    List<CSVRecord> invalidData = parse(Files.readString(outputDir.resolve(INVALID_DATA_FILE)));
    assertEquals(1, invalidData.size());
    List<String> cells = invalidData.get(0).toList();
    int errorCell = cells.size() - 1;
    assertEquals(List.of("2", "'-8", "'=1+1", "'@Sample", "'+bad-date", "'-12"), cells.subList(0, errorCell));
    assertFalse(cells.get(errorCell).isBlank(), "The rejected row has an error description");
  }

  /** Writes each row (its 6 text cells) with row numbers from 1. Returns the text of the invalid data file. */
  private static String writeRows(Path dir, String[]... rows) throws Exception {
    Path outputDir = Files.createDirectory(dir.resolve("out"));
    FileOutputSink sink = new FileOutputSink(outputDir,
      EngineRunTest.runParameters(dir, outputDir).getEncryptionKeyFile(), HashFileSidecarTest.defaultSidecar());
    sink.open("site1", "project1", LocalDateTime.now(CLOCK));
    try {
      for (int index = 0; index < rows.length; index++) {
        String[] row = rows[index];
        sink.writeInvalidRow(index + 1, row[0], row[1], row[2], row[3], row[4], row[5]);
      }
      sink.finish(0);
      return Files.readString(outputDir.resolve(INVALID_DATA_FILE), StandardCharsets.UTF_8);
    } finally {
      sink.abort(null);
    }
  }

  private static List<CSVRecord> parse(String text) throws Exception {
    CSVFormat format = CSVFormat.DEFAULT.builder().setHeader().setSkipHeaderRecord(true).get();
    try (CSVParser parser = CSVParser.parse(text, format)) {
      return parser.getRecords();
    }
  }
}
