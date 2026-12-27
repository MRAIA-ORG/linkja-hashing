package org.linkja.hashing;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BrokenBarrierException;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** A sink that keeps everything in memory. */
class MemorySink implements HashingOutputSink {
  final List<String> calls = new ArrayList<>();
  final List<String> hashedLines = new ArrayList<>();
  final List<List<Object>> invalidRows = new ArrayList<>();
  final CyclicBarrier openBarrier;
  LocalDateTime runTime;
  Throwable abortedBy;
  int finishedRows = -1;

  MemorySink() {
    this(null);
  }

  /** With a barrier, open() waits for the other runs, so that the runs overlap. */
  MemorySink(CyclicBarrier openBarrier) {
    this.openBarrier = openBarrier;
  }

  @Override
  public void open(String siteId, String projectId, LocalDateTime runTime) throws IOException {
    calls.add("open " + siteId + " " + projectId);
    this.runTime = runTime;
    if (openBarrier != null) {
      try {
        openBarrier.await(30, TimeUnit.SECONDS);
      } catch (InterruptedException | BrokenBarrierException | TimeoutException exc) {
        throw new IOException("The runs did not overlap", exc);
      }
    }
  }

  @Override
  public void writeHashedRow(long rowIndex, String patientId, String[] plainHashes) {
    hashedLines.add(patientId + "," + String.join(",", plainHashes).toUpperCase());
  }

  @Override
  public void writeInvalidRow(long rowNumber, String patientId, String firstName, String lastName,
                              String dateOfBirth, String ssn, String errorDescription) {
    invalidRows.add(List.of(rowNumber, patientId, firstName, lastName, dateOfBirth, ssn, errorDescription));
  }

  @Override
  public void finish(int totalHashedRows) {
    calls.add("finish");
    this.finishedRows = totalHashedRows;
  }

  @Override
  public void abort(Throwable failure) {
    calls.add("abort");
    this.abortedBy = failure;
  }
}
