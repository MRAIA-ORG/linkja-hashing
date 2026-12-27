package org.linkja.hashing;

import org.linkja.core.LinkjaException;

import java.io.IOException;
import java.time.LocalDateTime;

/**
 * Where one hashing run sends its results. One sink object serves one run at a time.
 *
 * <p>The call order of a run that completes is: {@link #open}, then zero or more {@link #writeHashedRow} and
 * {@link #writeInvalidRow} calls, then {@link #finish}.
 *
 * <p>A run that fails calls {@link #abort}. This can occur after a failed {@code open}, after a failed write or
 * worker, or after a completed {@code finish} when a later check fails. {@code abort} removes the output of the
 * current run only. It must not change the output of an earlier completed run when a sink is used again.
 */
public interface HashingOutputSink {
  /** The number of hash values in one hashed row. */
  int HASH_COLUMN_COUNT = 11;

  /** Starts the output of one run. */
  void open(String siteId, String projectId, LocalDateTime runTime) throws IOException, LinkjaException;

  /**
   * Writes one hashed row.
   * @param rowIndex The position of the row in the output. The first row is 1.
   * @param patientId The patient ID of the input row
   * @param plainHashes HASH_COLUMN_COUNT values in file order. A value that does not apply is an empty string.
   */
  void writeHashedRow(long rowIndex, String patientId, String[] plainHashes) throws IOException;

  /** Writes one rejected row, with the number of its input record and the reason. */
  void writeInvalidRow(long rowNumber, String patientId, String firstName, String lastName, String dateOfBirth,
                       String ssn, String errorDescription) throws IOException;

  /** Completes the output, when the total number of hashed rows is known. */
  void finish(int totalHashedRows) throws IOException, LinkjaException;

  /**
   * Removes the output of a run that did not complete.
   * @param failure The error that stopped the run. A problem during removal is added to it as a suppressed
   *                exception. When failure is null, the first such problem is thrown.
   */
  void abort(Throwable failure) throws IOException;
}
