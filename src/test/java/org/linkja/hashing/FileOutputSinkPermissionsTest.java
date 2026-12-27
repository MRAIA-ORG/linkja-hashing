package org.linkja.hashing;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.linkja.core.LinkjaException;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;

import java.nio.channels.SeekableByteChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystem;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.spi.FileSystemProvider;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** The output files hold patient data, so only the user who runs the program can read or write them. */
class FileOutputSinkPermissionsTest {
  private static final String OWNER_ONLY = "rw-------";
  private static final LocalDateTime RUN_TIME = LocalDateTime.of(2026, 1, 2, 3, 4, 5);
  private static final Map<String, String> FOUR_OWNER_ONLY_FILES = Map.of(
    "hashes_site1_project1_20260102030405.enc", OWNER_ONLY,
    "hashes_site1_project1_20260102030405.enc.meta", OWNER_ONLY,
    "DONOTSEND_crosswalk_site1_project1_20260102030405.csv", OWNER_ONLY,
    "DONOTSEND_invaliddata_site1_project1_20260102030405.csv", OWNER_ONLY);

  @Test
  void open_PosixFileSystem_MakesFourOwnerOnlyFiles(@TempDir Path dir) throws Exception {
    assumeTrue(dir.getFileSystem().supportedFileAttributeViews().contains("posix"));
    Path outputDir = Files.createDirectory(dir.resolve("out"));
    FileOutputSink sink = openSink(dir, outputDir);
    try {
      assertEquals(FOUR_OWNER_ONLY_FILES, permissions(outputDir));
      // finish opens the hash file a second time, to write the row count.
      sink.finish(0);
      assertEquals(FOUR_OWNER_ONLY_FILES, permissions(outputDir));
    } finally {
      sink.abort(null);
    }
  }

  /** With no posix view, e.g. on Windows, the file system refuses POSIX permissions with an error. */
  @ParameterizedTest
  @CsvSource({ "posix, 1", "acl, 0" })
  void openNewFile_GivesPermissionsInTheCreateCallOnlyOnPosix(String view, int expectedAttributes) throws Exception {
    Path path = Mockito.mock(Path.class);
    FileSystem fileSystem = Mockito.mock(FileSystem.class);
    FileSystemProvider provider = Mockito.mock(FileSystemProvider.class);
    Mockito.when(path.getFileSystem()).thenReturn(fileSystem);
    Mockito.when(fileSystem.provider()).thenReturn(provider);
    Mockito.when(fileSystem.supportedFileAttributeViews()).thenReturn(Set.of("basic", view));
    Mockito.when(provider.newByteChannel(Mockito.any(), Mockito.any(), Mockito.any(FileAttribute[].class)))
      .thenReturn(Mockito.mock(SeekableByteChannel.class));

    FileOutputSink.openNewFile(path);

    ArgumentCaptor<FileAttribute<?>[]> attributes = ArgumentCaptor.captor();
    Mockito.verify(provider).newByteChannel(Mockito.eq(path),
      Mockito.eq(Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)), attributes.capture());
    assertEquals(expectedAttributes, attributes.getValue().length);
    for (FileAttribute<?> attribute : attributes.getValue()) {
      assertEquals("posix:permissions", attribute.name());
      assertEquals(PosixFilePermissions.fromString(OWNER_ONLY), attribute.value());
    }
  }

  /** A link with the name of an output file must not send patient data to the file it points to. */
  @ParameterizedTest
  @ValueSource(booleans = { true, false })
  void openNewFile_SymbolicLink_IsRefused(boolean targetIsThere, @TempDir Path dir) throws Exception {
    assumeTrue(dir.getFileSystem().supportedFileAttributeViews().contains("posix"));
    Path target = dir.resolve("target.csv");
    if (targetIsThere) {
      Files.writeString(target, "earlier text");
    }
    Path link = Files.createSymbolicLink(dir.resolve("link.csv"), target);

    assertThrows(FileAlreadyExistsException.class, () -> FileOutputSink.openNewFile(link));

    assertEquals(targetIsThere, Files.exists(target));
    if (targetIsThere) {
      assertEquals("earlier text", Files.readString(target));
    }
  }

  /** An interrupt closes a file channel in the middle of a write, and close writes the last bytes of the buffer. */
  @Test
  void abort_InterruptedThread_AddsNoFailureAndKeepsInterruptFlag(@TempDir Path dir) throws Exception {
    Path outputDir = Files.createDirectory(dir.resolve("out"));
    FileOutputSink sink = openSink(dir, outputDir);
    LinkjaException failure = new LinkjaException("the run was interrupted");

    boolean interrupted;
    Thread.currentThread().interrupt();
    try {
      sink.abort(failure);
    } finally {
      // Thread.interrupted clears the flag, so the next test does not start interrupted.
      interrupted = Thread.interrupted();
    }
    assertTrue(interrupted);
    assertArrayEquals(new Throwable[0], failure.getSuppressed());
    assertEquals(Set.of(), EngineRunTest.listFiles(outputDir));
  }

  private static FileOutputSink openSink(Path dir, Path outputDir) throws Exception {
    FileOutputSink sink = new FileOutputSink(outputDir,
      EngineRunTest.runParameters(dir, outputDir).getEncryptionKeyFile(), HashFileSidecarTest.defaultSidecar());
    sink.open("site1", "project1", RUN_TIME);
    return sink;
  }

  /** The permissions of each file in folder, by file name. */
  private static Map<String, String> permissions(Path folder) throws Exception {
    Map<String, String> found = new TreeMap<>();
    for (Path path : EngineRunTest.listFiles(folder)) {
      found.put(path.getFileName().toString(), PosixFilePermissions.toString(Files.getPosixFilePermissions(path)));
    }
    return found;
  }
}
