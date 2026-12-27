package org.linkja.hashing;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.linkja.core.LinkjaException;

import java.io.IOException;
import java.io.StringReader;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.BrokenBarrierException;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RunnableFuture;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static org.junit.jupiter.api.Assertions.*;

/** Hashing runs with a fixed clock, output sinks, and more than one run in one JVM. All data is synthetic. */
class HashingRunTest {
  private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-01-02T03:04:05Z"), ZoneOffset.UTC);
  private static final Clock LATER_CLOCK = Clock.fixed(Instant.parse("2026-01-02T03:04:06Z"), ZoneOffset.UTC);
  private static final String HEADER = "patient_id,first_name,last_name,date_of_birth,social_security_number\n";
  private static final String EXTRACT = HEADER
    + "P001,Alice,Example,1980-01-15,234-56-7890\n"
    + "P002,Robert,Sample,1975-12-02,\n"
    + "P003,Carol,Testcase,2001-07-30,987-65-4320\n";
  private static final String DUPLICATE_ID_EXTRACT = HEADER
    + "P001,Alice,Example,1980-01-15,\n"
    + "P001,Robert,Sample,1975-12-02,\n";

  /** A sink that keeps everything in memory. */
  private static class MemorySink implements HashingOutputSink {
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

  @Test
  void run_InMemorySinkAndFixedClock_GivesReportTimeAndPlainHashes(@TempDir Path dir) throws Exception {
    Path outputDir = Files.createDirectory(dir.resolve("out"));
    EngineParameters parameters = EngineRunTest.runParameters(dir, outputDir);
    Engine engine = new Engine(parameters, EngineRunTest.createHashParameters(), null, CLOCK);
    MemorySink sink = new MemorySink();

    HashingReport report = engine.run(new StringReader(EXTRACT + "P004,Dana,Invalid,not-a-date,\n"), sink);

    assertEquals(new HashingReport(4, 3, 0, 1), report);
    assertEquals(List.of("Completed processing results:", "  4 data rows read", "  3 total hashed rows created",
      "     3 original data rows hashed", "     0 derived rows hashed", "  1 invalid rows"), report.toLines());
    assertEquals(LocalDateTime.of(2026, 1, 2, 3, 4, 5), sink.runTime);
    assertEquals(new HashSet<>(EngineRunTest.expectedHashLines()), new HashSet<>(sink.hashedLines));
    assertEquals(1, sink.invalidRows.size());
    assertEquals(List.of(4L, "P004", "Dana", "Invalid", "not-a-date", ""), sink.invalidRows.get(0).subList(0, 6));
    assertEquals(List.of("open site1 project1", "finish"), sink.calls);
    assertEquals(3, sink.finishedRows);
    assertEquals(Set.of(), EngineRunTest.listFiles(outputDir));
  }

  @Test
  void run_FailsOnInMemorySink_AbortsAndDoesNotFinish() {
    Engine engine = new Engine(new EngineParameters(), EngineRunTest.createHashParameters(), null, CLOCK);
    MemorySink sink = new MemorySink();

    LinkjaException exc = assertThrows(LinkjaException.class,
      () -> engine.run(new StringReader(DUPLICATE_ID_EXTRACT), sink));

    assertEquals(List.of("open site1 project1", "abort"), sink.calls);
    assertSame(exc, sink.abortedBy);
  }

  @Test
  void run_DerivedRow_IsHashedAndCounted() throws Exception {
    Engine engine = new Engine(new EngineParameters(), EngineRunTest.createHashParameters()) {
      @Override
      ExecutorService createThreadPool(int numThreads) {
        return new ThreadPoolExecutor(numThreads, numThreads, 0, TimeUnit.SECONDS, new LinkedBlockingQueue<>()) {
          @Override
          @SuppressWarnings("unchecked")
          protected <T> RunnableFuture<T> newTaskFor(Callable<T> task) {
            return super.newTaskFor(() -> {
              List<DataRow> rows = (List<DataRow>) task.call();
              rows.get(0).addDerivedRow((DataRow) rows.get(0).clone());
              return (T) rows;
            });
          }
        };
      }
    };
    MemorySink sink = new MemorySink();

    HashingReport report = engine.run(new StringReader(EXTRACT), sink);

    assertEquals(new HashingReport(3, 4, 1, 0), report);
    assertEquals(4, sink.hashedLines.size());
  }

  /** The run goes on as soon as the last result is written. The limit is far below the old pause of 1.5 seconds. */
  @Test
  void run_LastResultWritten_FinishesWithoutPause() throws Exception {
    long[] times = new long[2];
    MemorySink sink = new MemorySink() {
      @Override
      public void writeHashedRow(long rowIndex, String patientId, String[] plainHashes) {
        super.writeHashedRow(rowIndex, patientId, plainHashes);
        times[0] = System.nanoTime();
      }

      @Override
      public void finish(int totalHashedRows) {
        times[1] = System.nanoTime();
        super.finish(totalHashedRows);
      }
    };

    new Engine(new EngineParameters(), EngineRunTest.createHashParameters()).run(new StringReader(EXTRACT), sink);

    assertEquals(3, sink.hashedLines.size());
    long pauseMillis = TimeUnit.NANOSECONDS.toMillis(times[1] - times[0]);
    assertTrue(pauseMillis < 1000, "Pause after the last result: " + pauseMillis + " ms");
  }

  /** Each row is written one time with more batches than workers. One worker keeps the input order. */
  @ParameterizedTest
  @ValueSource(ints = { 1, 2, 5 })
  @Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void run_MoreBatchesThanWorkers_WritesEachRowOnce(int workers) throws Exception {
    StringBuilder extract = new StringBuilder(HEADER);
    List<String> expected = new ArrayList<>();
    for (int row = 0; row < 2000; row++) {
      extract.append("P").append(row).append(",Alice,Example,1980-01-15,\n");
      expected.add("P" + row);
    }
    EngineParameters parameters = new EngineParameters();
    parameters.setBatchSize(100);
    parameters.setNumWorkerThreads(workers);
    MemorySink sink = new MemorySink();

    HashingReport report = new Engine(parameters, EngineRunTest.createHashParameters())
      .run(new StringReader(extract.toString()), sink);

    assertEquals(new HashingReport(2000, 2000, 0, 0), report);
    List<String> written = new ArrayList<>(
      sink.hashedLines.stream().map(line -> line.substring(0, line.indexOf(','))).toList());
    if (workers > 1) {
      written.sort(null);
      expected.sort(null);
    }
    assertEquals(expected, written);
  }

  @Test
  void processPendingWork_NegativeLimit_IsRejected() {
    RowResultWriter writer = new RowResultWriter(EngineRunTest.createHashParameters(), Map.of());
    assertThrows(IllegalArgumentException.class, () -> writer.processPendingWork(null, null, 0, -1));
  }

  @Test
  void run_FileSinkWithFixedClock_NamesFilesFromClock(@TempDir Path dir) throws Exception {
    Path outputDir = Files.createDirectory(dir.resolve("out"));
    EngineParameters parameters = EngineRunTest.runParameters(dir, outputDir);
    new Engine(parameters, EngineRunTest.createHashParameters(), null, CLOCK) {
      @Override
      String createSecureHash(String hash, byte[] sessionKey, String rowId, String columnId) {
        return hash;
      }

      @Override
      String revertSecureHash(String secureHash, byte[] sessionKey, String rowId, String columnId) {
        return secureHash;
      }
    }.run();

    assertEquals(Set.of(outputDir.resolve("hashes_site1_project1_20260102030405.enc"),
      outputDir.resolve("hashes_site1_project1_20260102030405.enc.meta"),
      outputDir.resolve("DONOTSEND_crosswalk_site1_project1_20260102030405.csv"),
      outputDir.resolve("DONOTSEND_invaliddata_site1_project1_20260102030405.csv")),
      EngineRunTest.listFiles(outputDir));
  }

  @Test
  void run_ReusedFileSinkFails_KeepsFilesOfEarlierRun(@TempDir Path dir) throws Exception {
    Path outputDir = Files.createDirectory(dir.resolve("out"));
    EngineParameters parameters = EngineRunTest.runParameters(dir, outputDir);
    FileOutputSink sink = new FileOutputSink(outputDir, parameters.getEncryptionKeyFile(),
      HashFileSidecarTest.defaultSidecar(), FileOutputSink::openNewFile,
      (hash, sessionKey, rowId, columnId) -> hash, (hash, sessionKey, rowId, columnId) -> hash);
    Engine engine = new Engine(parameters, EngineRunTest.createHashParameters(), null, CLOCK);
    engine.run(new StringReader(EXTRACT), sink);
    Map<Path, List<Byte>> firstRun = contents(outputDir);
    assertEquals(4, firstRun.size());

    // A file name clash: the same clock gives the same names.
    assertThrows(LinkjaException.class, () -> engine.run(new StringReader(EXTRACT), sink));
    assertEquals(firstRun, contents(outputDir));

    // A failure after the second run made its own files.
    Engine later = new Engine(parameters, EngineRunTest.createHashParameters(), null, LATER_CLOCK);
    assertThrows(LinkjaException.class, () -> later.run(new StringReader(DUPLICATE_ID_EXTRACT), sink));
    assertEquals(firstRun, contents(outputDir));

    // A failure before open(): the run has no hash settings, so abort() must not run.
    Engine noSettings = new Engine(parameters, null, null, LATER_CLOCK);
    assertThrows(NullPointerException.class, () -> noSettings.run(new StringReader(EXTRACT), sink));
    assertEquals(firstRun, contents(outputDir));

    // A failure after finish() still removes the files of that run only.
    sink.open("site1", "project1", LocalDateTime.now(LATER_CLOCK));
    sink.finish(0);
    sink.abort(null);
    assertEquals(firstRun, contents(outputDir));
  }

  @Test
  void run_TwoEnginesWithDifferentSettings_ShareNoState() throws Exception {
    ReferenceLists defaults = ReferenceLists.loadDefaults();
    ReferenceLists withPrefix = withNameAffixes(defaults, List.of("DR "), List.of());
    ReferenceLists withSuffix = withNameAffixes(defaults, List.of(), List.of(" JR"));
    HashParameters otherSite = EngineRunTest.createHashParameters();
    otherSite.setSiteId("site2");
    otherSite.setPrivateSalt("another-private-salt-for-tests-9876543210");
    String input = HEADER + "P001,Dr Alice,Example Jr,1980-01-15,\n";

    // Both engines exist before the first run, so a later constructor cannot change an earlier engine unseen.
    Engine first = new Engine(new EngineParameters(), EngineRunTest.createHashParameters(), withPrefix, CLOCK);
    Engine second = new Engine(new EngineParameters(), otherSite, withSuffix, CLOCK);

    // Each engine gives the hashes of the name that its own lists normalize to.
    List<String> firstExpected = hashedLines(first, HEADER + "P001,Alice,Example Jr,1980-01-15,\n");
    List<String> secondExpected = hashedLines(second, HEADER + "P001,Dr Alice,Example,1980-01-15,\n");
    assertNotEquals(firstExpected, secondExpected);
    assertEquals(firstExpected, hashedLines(first, input));
    assertEquals(secondExpected, hashedLines(second, input));

    CyclicBarrier barrier = new CyclicBarrier(2);
    MemorySink firstSink = new MemorySink(barrier);
    MemorySink secondSink = new MemorySink(barrier);
    runTogether(() -> first.run(new StringReader(input), firstSink),
      () -> second.run(new StringReader(input), secondSink));
    assertEquals(firstExpected, firstSink.hashedLines);
    assertEquals(secondExpected, secondSink.hashedLines);
    assertEquals("open site2 project1", secondSink.calls.get(0));
  }

  @Test
  void run_TwoCallsOnOneEngine_ShareNoState() throws Exception {
    Engine engine = new Engine(new EngineParameters(), EngineRunTest.createHashParameters(), null, CLOCK);
    String otherExtract = "PATIENT_ID,dob,last_name,first_name\n"
      + "Q001,1990-03-04,Other,Erin\n"
      + "Q002,bad,Other,Frank\n";
    List<String> expected = hashedLines(engine, EXTRACT);
    List<String> otherExpected = hashedLines(engine, otherExtract);

    CyclicBarrier barrier = new CyclicBarrier(2);
    MemorySink sink = new MemorySink(barrier);
    MemorySink otherSink = new MemorySink(barrier);
    List<HashingReport> reports = runTogether(() -> engine.run(new StringReader(EXTRACT), sink),
      () -> engine.run(new StringReader(otherExtract), otherSink));

    assertEquals(List.of(new HashingReport(3, 3, 0, 0), new HashingReport(2, 1, 0, 1)), reports);
    assertEquals(new HashSet<>(expected), new HashSet<>(sink.hashedLines));
    assertEquals(otherExpected, otherSink.hashedLines);
    assertEquals(List.of(), engine.getExecutionReport());
  }

  @Test
  void referenceLists_LoadDefaults_RejectsChanges() throws Exception {
    ReferenceLists lists = ReferenceLists.loadDefaults();
    for (Map<String, String> map : List.of(lists.canonicalHeaderNames(), lists.genericNames(), lists.fieldIds())) {
      assertFalse(map.isEmpty());
      assertThrows(UnsupportedOperationException.class, () -> map.put("key", "value"));
    }
    for (List<String> list : List.of(lists.prefixes(), lists.suffixes())) {
      assertFalse(list.isEmpty());
      assertThrows(UnsupportedOperationException.class, () -> list.add("value"));
    }
  }

  @Test
  void runClasses_HaveNoStaticStateThatChanges() {
    for (Class<?> type : List.of(Engine.class, EngineWorkerThread.class,
      org.linkja.hashing.steps.NormalizationStep.class)) {
      assertEquals(List.of(), Arrays.stream(type.getDeclaredFields())
        .filter(field -> Modifier.isStatic(field.getModifiers()) && !Modifier.isFinal(field.getModifiers()))
        .map(field -> type.getSimpleName() + "." + field.getName())
        .toList());
    }
  }

  private static ReferenceLists withNameAffixes(ReferenceLists base, List<String> prefixes, List<String> suffixes) {
    return new ReferenceLists(base.canonicalHeaderNames(), prefixes, suffixes, base.genericNames(), base.fieldIds());
  }

  private static List<String> hashedLines(Engine engine, String extract) throws Exception {
    MemorySink sink = new MemorySink();
    engine.run(new StringReader(extract), sink);
    return sink.hashedLines;
  }

  private static <T> List<T> runTogether(Callable<T> first, Callable<T> second) throws Exception {
    ExecutorService runs = Executors.newFixedThreadPool(2);
    try {
      List<T> results = new ArrayList<>();
      for (Future<T> future : runs.invokeAll(List.of(first, second), 60, TimeUnit.SECONDS)) {
        results.add(future.get());
      }
      return results;
    } finally {
      runs.shutdownNow();
    }
  }

  private static Map<Path, List<Byte>> contents(Path folder) throws Exception {
    Map<Path, List<Byte>> files = new HashMap<>();
    for (Path file : EngineRunTest.listFiles(folder)) {
      List<Byte> bytes = new ArrayList<>();
      for (byte value : Files.readAllBytes(file)) {
        bytes.add(value);
      }
      files.put(file, bytes);
    }
    return files;
  }
}
