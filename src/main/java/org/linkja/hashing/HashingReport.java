package org.linkja.hashing;

import java.util.List;

/**
 * The row counts of one completed hashing run.
 *
 * @param inputRows Data rows that the run read
 * @param hashedRows Rows in the hash file, derived rows included
 * @param derivedRows Rows that the run made from input rows
 * @param invalidRows Rows that the run rejected
 */
public record HashingReport(int inputRows, int hashedRows, int derivedRows, int invalidRows) {

  /** Rows in the hash file that come straight from an input row. */
  public int originalHashedRows() {
    return hashedRows - derivedRows;
  }

  /** The lines that the program prints at the end of a run. */
  public List<String> toLines() {
    return List.of(
      "Completed processing results:",
      String.format("  %d data rows read", inputRows),
      String.format("  %d total hashed rows created", hashedRows),
      String.format("     %d original data rows hashed", originalHashedRows()),
      String.format("     %d derived rows hashed", derivedRows),
      String.format("  %d invalid rows", invalidRows));
  }
}
