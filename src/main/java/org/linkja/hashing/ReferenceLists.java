package org.linkja.hashing;

import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;
import org.linkja.core.LinkjaException;
import org.linkja.hashing.steps.ExclusionStep;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * The reference lists that a hashing run reads: header names, name prefixes, name suffixes, generic names and field
 * IDs. All collections are copies that do not accept changes, so runs can share one instance.
 *
 * @param canonicalHeaderNames Key: a column name in lowercase. Value: the canonical field name.
 * @param prefixes Name prefixes, in the order of the file
 * @param suffixes Name suffixes, in the order of the file
 * @param genericNames Key: a generic name. Value: the match rule.
 * @param fieldIds Key: a canonical field name. Value: the field ID that goes into the hash input.
 */
public record ReferenceLists(Map<String, String> canonicalHeaderNames, List<String> prefixes, List<String> suffixes,
                             Map<String, String> genericNames, Map<String, String> fieldIds) {

  public ReferenceLists {
    canonicalHeaderNames = Map.copyOf(canonicalHeaderNames);
    prefixes = List.copyOf(prefixes);
    suffixes = List.copyOf(suffixes);
    genericNames = Map.copyOf(genericNames);
    fieldIds = Map.copyOf(fieldIds);
  }

  /**
   * Loads the lists from the 5 configuration files that are part of this program.
   * @throws IOException When a file is missing or cannot be read
   * @throws LinkjaException When the generic names file has an entry that is not valid
   */
  public static ReferenceLists loadDefaults() throws IOException, LinkjaException {
    HashMap<String, String> canonicalHeaderNames = new HashMap<String, String>();
    for (CSVRecord csvRecord : readCsv("/configuration/canonical-header-names.csv")) {
      canonicalHeaderNames.put(csvRecord.get(0).trim().toLowerCase(Locale.ROOT), csvRecord.get(1).trim().toLowerCase(Locale.ROOT));
    }

    HashMap<String, String> genericNames = new HashMap<String, String>();
    for (CSVRecord csvRecord : readCsv("/configuration/generic-names.csv")) {
      String name = csvRecord.get(0);
      String match = csvRecord.get(1);
      ExclusionStep.addMatchRuleToCollection(name, match, csvRecord.getRecordNumber(), genericNames);
    }

    HashMap<String, String> fieldIds = new HashMap<String, String>();
    for (CSVRecord csvRecord : readCsv("/configuration/field-ids.csv")) {
      // We match our canonical field names as case-insensitive, but note that we want to take the mapped field ID
      // exactly as it is entered (with the exception of leading/trailing whitespace).
      fieldIds.put(csvRecord.get(0).trim().toLowerCase(Locale.ROOT), csvRecord.get(1).trim());
    }

    return new ReferenceLists(canonicalHeaderNames, readLines("/configuration/prefixes.txt"),
      readLines("/configuration/suffixes.txt"), genericNames, fieldIds);
  }

  /** All records of a bundled CSV file, without its header line. */
  private static List<CSVRecord> readCsv(String resource) throws IOException {
    CSVFormat format = CSVFormat.DEFAULT.builder().setHeader().get();
    try (InputStream stream = open(resource);
         CSVParser parser = CSVParser.parse(stream, StandardCharsets.UTF_8, format)) {
      return parser.getRecords();
    }
  }

  /** All lines of a bundled text file. A space at the start or the end of a line stays. */
  private static List<String> readLines(String resource) throws IOException {
    try (BufferedReader buffer = new BufferedReader(new InputStreamReader(open(resource), StandardCharsets.UTF_8))) {
      return buffer.lines().collect(Collectors.toList());
    }
  }

  private static InputStream open(String resource) throws IOException {
    InputStream stream = ReferenceLists.class.getResourceAsStream(resource);
    if (stream == null) {
      throw new IOException("The bundled file " + resource + " is missing.");
    }
    return stream;
  }
}
