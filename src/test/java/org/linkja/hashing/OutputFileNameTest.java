package org.linkja.hashing;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.linkja.core.LinkjaException;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** The site ID and the project ID are in the output file names, so they must not move a file to another folder. */
class OutputFileNameTest {
  private static final LocalDateTime RUN_TIME = LocalDateTime.of(2026, 1, 2, 3, 4, 5);
  private static final List<String> NAME_STARTS = List.of("hashes_", "DONOTSEND_crosswalk_", "DONOTSEND_invaliddata_");
  // The tests compare the full message, so they also prove that it does not give the refused value.
  private static final String REFUSAL = "The %s has a character that is not allowed. "
    + "Get a new salt file where it has no /, \\, .. or control character.";

  /** The value "a/../../escape" leaves the output folder on Linux and macOS only when these folders are there. */
  @ParameterizedTest
  @ValueSource(strings = { "../escape", "a/../../escape", "a/b", "a\\b", "a..b", "a\tb", "a\nb", "a\0b", "a\u007fb",
    "a\u0085b" })
  void open_UnsafeId_StopsBeforeAnyFile(String unsafe, @TempDir Path dir) throws Exception {
    Path outputDir = Files.createDirectory(dir.resolve("out"));
    for (String start : NAME_STARTS) {
      Files.createDirectory(outputDir.resolve(start + "a"));
      Files.createDirectory(outputDir.resolve(start + "site1_a"));
    }
    File publicKey = EngineRunTest.runParameters(dir, outputDir).getEncryptionKeyFile();
    Set<Path> before = allPaths(dir);
    FileOutputSink sink = new FileOutputSink(outputDir, publicKey, HashFileSidecarTest.defaultSidecar());

    assertAll(
      () -> assertRefused(sink, unsafe, "project1", "site ID"),
      () -> assertRefused(sink, "site1", unsafe, "project ID"),
      () -> assertEquals(before, allPaths(dir)));
  }

  @Test
  void checkId_Null_IsRefused() {
    LinkjaException refusal = assertThrows(LinkjaException.class, () -> OutputFileName.checkId("site ID", null));
    assertEquals(String.format(REFUSAL, "site ID"), refusal.getMessage());
  }

  /** The opener keeps the bytes in memory, so the test writes no file into the current folder. */
  @ParameterizedTest
  @ValueSource(strings = { ".", "./", "", "out", "out/../out", ".." })
  void open_GoodIdInRelativeFolder_OpensFourFilesInThatFolder(String folder, @TempDir Path dir) throws Exception {
    List<Path> opened = new ArrayList<>();
    File publicKey = EngineRunTest.runParameters(dir, dir).getEncryptionKeyFile();
    FileOutputSink sink = new FileOutputSink(Path.of(folder), publicKey, HashFileSidecarTest.defaultSidecar(), path -> {
      opened.add(path);
      return new ByteArrayOutputStream();
    }, null, null);

    sink.open("site.1", "My Project", RUN_TIME);

    assertEquals(List.of(
      Path.of(folder).resolve("hashes_site.1_My Project_20260102030405.enc"),
      Path.of(folder).resolve("DONOTSEND_crosswalk_site.1_My Project_20260102030405.csv"),
      Path.of(folder).resolve("DONOTSEND_invaliddata_site.1_My Project_20260102030405.csv"),
      Path.of(folder).resolve("hashes_site.1_My Project_20260102030405.enc.meta")), opened);
  }

  @ParameterizedTest
  @ValueSource(strings = { ".", "", "out", "/" })
  void resolve_NameThatIsNotDirectlyInFolder_IsRefused(String folder) {
    for (String name : List.of("../../out2/escape.enc", "sub/escape.enc", "sub/../escape.enc", "a\0b.enc", "..", ".",
        "")) {
      LinkjaException refusal =
        assertThrows(LinkjaException.class, () -> OutputFileName.resolve(Path.of(folder), name), name);
      assertEquals("The name of an output file leads out of the output folder. "
        + "Get a new salt file with a different site ID or project ID.", refusal.getMessage());
    }
  }

  @ParameterizedTest
  @ValueSource(strings = { ".", "./", "", "out", "out/../out", "..", "/" })
  void resolve_GoodName_KeepsFolderAsGiven(String folder) throws Exception {
    assertEquals(Path.of(folder).resolve("hashes_1.enc"), OutputFileName.resolve(Path.of(folder), "hashes_1.enc"));
  }

  private static void assertRefused(FileOutputSink sink, String siteId, String projectId, String label) {
    LinkjaException refusal = assertThrows(LinkjaException.class, () -> sink.open(siteId, projectId, RUN_TIME));
    assertEquals(String.format(REFUSAL, label), refusal.getMessage());
  }

  /** Each file and folder below folder, at any depth. */
  private static Set<Path> allPaths(Path folder) throws Exception {
    try (Stream<Path> paths = Files.walk(folder)) {
      return paths.collect(Collectors.toSet());
    }
  }
}
