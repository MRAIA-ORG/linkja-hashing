package org.linkja.hashing;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.linkja.core.LinkjaException;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

/** The shipped config.properties sets the shortest salt that a run accepts, for the private and the project salt. */
class MinSaltLengthTest {
  @Test
  void loadConfig_ShippedFile_Gives32() throws Exception {
    assertEquals(32, shippedMinimum());
    assertEquals(EngineParameters.DEFAULT_MIN_SALT_LENGTH, shippedMinimum());
  }

  @Test
  void parseProjectSalt_BothSalts32_Accepted(@TempDir Path dir) throws Exception {
    HashParameters parameters = Runner.parseProjectSalt(saltFile(dir, 32, 32).toFile(), shippedMinimum());

    assertEquals("p".repeat(32), parameters.getPrivateSalt());
    assertEquals("j".repeat(32), parameters.getProjectSalt());
  }

  /** The error gives the two lengths and no salt. */
  @ParameterizedTest
  @CsvSource({"13, 13, 13", "31, 32, 31", "32, 31, 31"})
  void parseProjectSalt_ShortSalt_Rejected(int privateLength, int projectLength, int shortest, @TempDir Path dir)
    throws Exception {
    Path saltFile = saltFile(dir, privateLength, projectLength);
    int minimum = shippedMinimum();

    String message = assertThrows(LinkjaException.class,
      () -> Runner.parseProjectSalt(saltFile.toFile(), minimum)).getMessage();

    assertTrue(message.contains("must be at least 32 characters long, but the one provided is " + shortest), message);
    assertFalse(message.contains("ppp") || message.contains("jjj"), message);
  }

  private static int shippedMinimum() throws Exception {
    return Runner.loadConfig(new EngineParameters()).getMinSaltLength();
  }

  private static Path saltFile(Path dir, int privateLength, int projectLength) throws Exception {
    return Files.writeString(dir.resolve("salt.txt"),
      "001,Test Site," + "p".repeat(privateLength) + "," + "j".repeat(projectLength) + ",Test Project\n");
  }
}
