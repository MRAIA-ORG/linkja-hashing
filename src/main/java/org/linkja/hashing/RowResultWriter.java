package org.linkja.hashing;

import org.linkja.core.LinkjaException;
import org.linkja.hashing.steps.HashingStep;

import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorCompletionService;

/**
 * Takes the completed rows of one run from the workers, hashes them and sends them to the sink. It holds the row
 * counts of that run, so each run makes a new one.
 */
class RowResultWriter {
  private static final String EMPTY_HASH = "";

  private final HashingStep hashingStep;

  private int numCompletedJobs = 0;
  private int numInvalidRows = 0;
  private int numDerivedRows = 0;
  private int outputRowIndex = 0;

  RowResultWriter(HashParameters hashParameters, Map<String, String> fieldIds) {
    this.hashingStep = new HashingStep(hashParameters, new HashMap<>(fieldIds));
  }

  /** The number of worker jobs whose results are written. */
  int numCompletedJobs() {
    return this.numCompletedJobs;
  }

  /** The counts of this run, when it read numInputRows data rows. */
  HashingReport toReport(int numInputRows) {
    int totalHashedRows = (numInputRows - this.numInvalidRows + this.numDerivedRows);
    return new HashingReport(numInputRows, totalHashedRows, this.numDerivedRows, this.numInvalidRows);
  }

  /**
   * Write the results of completed jobs until at most maxPendingJobs submitted jobs remain. This call waits for a
   * worker only while more jobs than that remain, so it never waits for a job that was not submitted.
   * @param taskQueue
   * @param sink
   * @param numSubmittedJobs
   * @param maxPendingJobs
   * @throws IllegalArgumentException When maxPendingJobs is negative, because the wait would then never end.
   * @throws LinkjaException When a worker or the writing of a result fails. The message names the failure.
   */
  void processPendingWork(ExecutorCompletionService<List<DataRow>> taskQueue, HashingOutputSink sink,
                          int numSubmittedJobs, int maxPendingJobs) throws LinkjaException {
    if (maxPendingJobs < 0) {
      throw new IllegalArgumentException("maxPendingJobs must be >=0, but it is " + maxPendingJobs);
    }
    try {
      while (numSubmittedJobs - this.numCompletedJobs > maxPendingJobs) {
        writeResults(taskQueue.take().get(), sink);
        this.numCompletedJobs++;
      }
    }
    catch (Exception exc) {
      if (exc instanceof InterruptedException) {
        Thread.currentThread().interrupt();  // Keep the interrupt for the caller
      }
      // A worker failure comes wrapped in an ExecutionException. Name the failure inside it. An Error, e.g. a
      // LinkageError of the crypto C library, is thrown as it is, the same as when the run thread throws it.
      Throwable cause = (exc instanceof ExecutionException && exc.getCause() != null) ? exc.getCause() : exc;
      if (cause instanceof Error) {
        throw (Error) cause;
      }
      String reason = (cause.getMessage() != null) ? cause.getMessage() : cause.toString();
      LinkjaException stop = new LinkjaException("The run stopped while writing the results: " + reason);
      stop.initCause(exc);
      throw stop;
    }
  }

  /**
   * Write out a collection of DataRow results
   * @param rows
   * @param sink
   * @throws IOException
   */
  private void writeResults(List<DataRow> rows, HashingOutputSink sink) throws IOException {
    if (rows == null) {
      return;
    }

    for (DataRow row : rows) {
      writeResult(row, sink);
    }
  }

  /**
   * Utility method to write out the appropriate columns for a data row.
   * @param row
   * @param sink
   * @throws IOException
   */
  private void writeResult(DataRow row, HashingOutputSink sink) throws IOException {
    if (row == null) {
      return;
    }

    // If the SSN is not set, we write out a blank string.  Although we can generate a hash with a blank SSN, it's
    // potentially misleading during the matching phase, so we choose instead to not provide output for SSN-related hashes.
    boolean hasSsn = !(row.get(Engine.SOCIAL_SECURITY_NUMBER) == null || row.get(Engine.SOCIAL_SECURITY_NUMBER).equals(""));
    boolean shouldProcess = row.shouldProcess();
    if (shouldProcess) {
      // We only do hashing outside of our worker threads because we need to know the order the rows are being written
      // to the output file.
      this.hashingStep.run(row);
      shouldProcess = row.shouldProcess(); // Update status in case hashing failed
      if (shouldProcess) {
        this.outputRowIndex++;

        // The order of these values is the column order of the hash file.
        String[] plainHashes = {
          safeGetRowField(row, HashingStep.PIDHASH_FIELD),
          safeGetRowField(row, HashingStep.FNAMELNAMEDOBSSN_FIELD, hasSsn),
          safeGetRowField(row, HashingStep.LNAMEFNAMEDOBSSN_FIELD, hasSsn),
          safeGetRowField(row, HashingStep.FNAMELNAMEDOB_FIELD),
          safeGetRowField(row, HashingStep.LNAMEFNAMEDOB_FIELD),
          safeGetRowField(row, HashingStep.FNAMELNAMETDOBSSN_FIELD, hasSsn),
          safeGetRowField(row, HashingStep.FNAMELNAMETDOB_FIELD),
          safeGetRowField(row, HashingStep.FNAME3LNAMEDOBSSN_FIELD, hasSsn),
          safeGetRowField(row, HashingStep.FNAME3LNAMEDOB_FIELD),
          safeGetRowField(row, HashingStep.FNAMELNAMEDOBDSSN_FIELD, hasSsn),
          safeGetRowField(row, HashingStep.FNAMELNAMEDOBYSSN_FIELD, hasSsn) };
        sink.writeHashedRow(this.outputRowIndex, (String)row.get(Engine.PATIENT_ID_FIELD), plainHashes);

        // Process all derived rows as well
        if (row.hasDerivedRows()) {
          for (DataRow derivedRow : row.getDerivedRows()) {
            this.numDerivedRows++;
            writeResult(derivedRow, sink);
          }
        }
      }
    }

    if (!shouldProcess) {
      this.numInvalidRows++;
      sink.writeInvalidRow(
              row.getRowNumber(),
              (String)row.get(Engine.PATIENT_ID_FIELD),
              (String)row.get(Engine.FIRST_NAME_FIELD),
              (String)row.get(Engine.LAST_NAME_FIELD),
              (String)row.get(Engine.DATE_OF_BIRTH_FIELD),
              hasSsn ? (String)row.get(Engine.SOCIAL_SECURITY_NUMBER) : "",
              row.getInvalidReason());
    }
  }

  private String safeGetRowField(DataRow row, String rowName) {
    return safeGetRowField(row, rowName, true);
  }

  private String safeGetRowField(DataRow row, String rowName, boolean shouldProcess) {
    if (!shouldProcess || !row.containsKey(rowName)) {
      return EMPTY_HASH;
    }
    return (String)row.get(rowName);
  }
}
