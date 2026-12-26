package org.linkja.hashing;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.linkja.core.LinkjaException;
import org.linkja.hashing.steps.NormalizationStep;
import org.linkja.hashing.steps.ValidationFilterStep;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Birth dates with month names, and the run config key input.date_locale. A test that needs a computer language sets
 * it through underDefaultLocale(), which puts the old one back.
 */
class DateLocaleTest {
  @TempDir
  static Path dir;
  private static Path publicKey;
  private static Path privateKey;
  private static Path saltFile;

  @BeforeAll
  static void makeKeysAndSalt() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    KeyPair pair = generator.generateKeyPair();
    publicKey = write("public.key", pem("PUBLIC KEY", pair.getPublic().getEncoded()));
    privateKey = write("private.key", pem("PRIVATE KEY", pair.getPrivate().getEncoded()));
    saltFile = write("salt.txt", String.format("001,Test Site,%s,%s,Test Project\n", randomHex(), randomHex()));
  }

  // ---- End to end: run config to decrypted hash file ----

  @ParameterizedTest
  @ValueSource(strings = { "fr-FR", "de-DE", "tr-TR" })
  void dateLocale_EnglishMonthName_HashesAsIsoDate(String computerLocale) throws Throwable {
    underDefaultLocale(computerLocale, () -> assertHashesAsIsoDate("01-Jan-1980",
      "input.date_format=dd-MMM-uuuu", "input.date_locale=en-US"));
  }

  @ParameterizedTest
  @CsvSource({ "es-ES, 01-ene-1980, dd-MMM-uuuu", "fr-FR, 01 janvier 1980, dd MMMM uuuu" })
  void noDateLocale_ComputerLanguageMonthName_HashesAsIsoDate(String computerLocale, String dob, String format)
    throws Throwable {
    underDefaultLocale(computerLocale, () -> assertHashesAsIsoDate(dob, "input.date_format=" + format));
  }

  @Test
  void blankDateLocale_SameAsUnset() throws Throwable {
    underDefaultLocale("es-ES", () -> assertHashesAsIsoDate("01-ene-1980",
      "input.date_format=dd-MMM-uuuu", "input.date_locale="));
  }

  @ParameterizedTest
  @ValueSource(strings = { "en_US", "zz-ZZ", "123" })
  void invalidDateLocale_StopsBeforeOutput_NamesKey(String tag) throws Exception {
    Path out = newDir();
    List<String> lines = config("01-Jan-1980", out, "input.date_format=dd-MMM-uuuu", "input.date_locale=" + tag);
    LinkjaException exc = assertThrows(LinkjaException.class, () -> hash(lines));
    assertTrue(exc.getMessage().contains("input.date_locale"), exc.getMessage());
    assertTrue(exc.getMessage().contains("en-US"), exc.getMessage());
    assertNoOutput(out);
  }

  @Test
  void dateLocaleWithoutDateFormat_StopsBeforeOutput_NamesBothKeys() throws Exception {
    Path out = newDir();
    List<String> lines = config("1980-01-01", out, "input.date_locale=en-US");
    LinkjaException exc = assertThrows(LinkjaException.class, () -> hash(lines));
    assertTrue(exc.getMessage().contains("input.date_locale"), exc.getMessage());
    assertTrue(exc.getMessage().contains("input.date_format"), exc.getMessage());
    assertNoOutput(out);
  }

  // ---- NormalizationStep ----

  @ParameterizedTest
  @CsvSource({ "en-US, 01-Jan-1980", "es-ES, 01-ene-1980" })
  void normalizationRun_MixedCaseMonthName(String computerLocale, String dob) throws Throwable {
    underDefaultLocale(computerLocale, () -> {
      NormalizationStep step = new NormalizationStep(null, null,
        EngineParameters.dateOfBirthFormatter("dd-MMM-uuuu"));
      DataRow row = new DataRow();
      row.put(Engine.DATE_OF_BIRTH_FIELD, "  " + dob + " ");
      assertEquals("1980-01-01", step.run(row).get(Engine.DATE_OF_BIRTH_FIELD));
      assertEquals("1980-01-01", step.normalizeDate(" " + dob + " "));
    });
  }

  // ---- EngineParameters ----

  @Test
  void parseDateLocale_ValidBlankAndInvalidTags() throws LinkjaException {
    assertNull(EngineParameters.parseDateLocale(null));
    assertNull(EngineParameters.parseDateLocale("  "));
    assertEquals(Locale.US, EngineParameters.parseDateLocale(" en-US "));
    for (String tag : List.of("en_US", "zz-ZZ", "123", "x-private")) {
      assertThrows(LinkjaException.class, () -> EngineParameters.parseDateLocale(tag), tag);
    }
  }

  @Test
  void dateOfBirthFormatter_UsesGivenLocale() throws Throwable {
    underDefaultLocale("fr-FR", () -> assertEquals(LocalDate.of(1980, 1, 1),
      LocalDate.parse("01-Jan-1980", EngineParameters.dateOfBirthFormatter("dd-MMM-uuuu", Locale.US))));
  }

  @Test
  void setDateFormat_WithDateLocale() throws Throwable {
    underDefaultLocale("fr-FR", () -> {
      EngineParameters parameters = new EngineParameters();
      parameters.setDateFormat("dd-MMM-uuuu", "es-ES");
      assertEquals(LocalDate.of(1980, 1, 1), LocalDate.parse("01-ene-1980", parameters.getDateOfBirthFormatter()));
      assertThrows(LinkjaException.class, () -> parameters.setDateFormat(null, "en-US"));
      parameters.setDateFormat(null, null);
      assertSame(ValidationFilterStep.DATE_OF_BIRTH_FORMATTER, parameters.getDateOfBirthFormatter());
    });
  }

  // ---- Helpers ----

  private static void underDefaultLocale(String languageTag, Executable body) throws Throwable {
    Locale original = Locale.getDefault();
    try {
      Locale.setDefault(Locale.forLanguageTag(languageTag));
      body.execute();
    }
    finally {
      Locale.setDefault(original);
    }
  }

  /** The one person with this birth date text must hash as the same person with the birth date 1980-01-01. */
  private static void assertHashesAsIsoDate(String dob, String... keys) throws Exception {
    List<String> actual = hash(config(dob, newDir(), keys));
    assertEquals(1, actual.size());
    assertEquals(hash(config("1980-01-01", newDir())), actual);
  }

  /** The run config lines for a one-person extract with this birth date, plus the extra keys. */
  private static List<String> config(String dob, Path out, String... keys) throws Exception {
    Path extract = write("extract.csv", "patient_id,first_name,last_name,dob,ssn\nP1,Alice,Smith," + dob
      + ",123-45-6780\n");
    List<String> lines = new ArrayList<>(List.of(
      "site.salt_file=" + saltFile,
      "aggregator.public_key=" + publicKey,
      "site.private_date=01/01/2018",
      "input.file=" + extract,
      "output.directory=" + out));
    lines.addAll(List.of(keys));
    return lines;
  }

  /** Runs hashing the way Runner.main does, and returns the decrypted hash rows, sorted. */
  private static List<String> hash(List<String> configLines) throws Exception {
    Path runConfig = write("run.properties", String.join("\n", configLines) + "\n");
    EngineParameters parameters = Runner.buildParameters(Runner.parseCommandLine(Runner.setUpCommandLine(),
      new String[] { "--config", runConfig.toString() }));
    HashParameters hashParameters = Runner.parseProjectSalt(parameters.getSaltFile(), parameters.getMinSaltLength());
    hashParameters.setPrivateDate(parameters.getPrivateDate());
    // As in RunConfigTest: CI has only the public build of the C library, which has no secure hash calls.
    new Engine(parameters, hashParameters) {
      @Override
      String createSecureHash(String hash, byte[] sessionKey, String rowId, String tokenId) {
        return hash;
      }

      @Override
      String revertSecureHash(String secureHash, byte[] sessionKey, String rowId, String tokenId) {
        return secureHash;
      }
    }.run();
    return RunConfigTest.decryptHashFile(parameters.getOutputDirectory(), privateKey);
  }

  private static Path write(String name, String content) throws Exception {
    return Files.writeString(Files.createTempDirectory(dir, "in").resolve(name), content);
  }

  private static Path newDir() throws Exception {
    return Files.createTempDirectory(dir, "out");
  }

  private static void assertNoOutput(Path out) throws Exception {
    try (Stream<Path> files = Files.list(out)) {
      assertEquals(0, files.count());
    }
  }

  private static String pem(String type, byte[] der) {
    return String.format("-----BEGIN %s-----\n%s\n-----END %s-----\n", type,
      Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der), type);
  }

  private static String randomHex() {
    byte[] bytes = new byte[32];
    new SecureRandom().nextBytes(bytes);
    return HexFormat.of().formatHex(bytes);
  }
}
