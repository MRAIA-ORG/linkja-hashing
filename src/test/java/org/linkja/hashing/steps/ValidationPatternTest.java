package org.linkja.hashing.steps;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.List;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

/** The patient ID and name patterns give the results of the first patterns, and stay fast on a long value. */
class ValidationPatternTest {
  /** The first patterns. They are correct, but slow on a long value that does not match. */
  private static final Pattern FIRST_PATIENT_ID = Pattern.compile(
    "^[a-z0-9 \\-\\.\\#_]*[a-z0-9]+[a-z0-9 \\-\\.\\#_]*$", Pattern.CASE_INSENSITIVE);
  private static final Pattern FIRST_NAME = Pattern.compile(".*[a-z]+.*[a-z]+.*", Pattern.CASE_INSENSITIVE);

  /** Letters, digits, permitted marks, each line end, and letters outside a to z. */
  private static final List<String> CHARACTERS = List.of("a", "z", "A", "Z", "0", "9", " ", "-", ".", "#", "_", "!",
    "\n", "\r", "\u0085", "\u2028", "\u2029", "\u00e9", "\u212a", "\u017f");
  private static final int LONGEST_COMPARED = 4;

  private static final int LONG = 200_000;
  private static final Duration LIMIT = Duration.ofSeconds(2);

  private final ValidationFilterStep step = new ValidationFilterStep();

  @Test
  void patterns_ShortValues_SameResultAsFirstPatterns() {
    compareFrom("");
  }

  @ParameterizedTest
  @ValueSource(strings = {"a", " "})
  void isValidPatientIdentifierFormat_LongInvalidValue_IsFast(String character) {
    String value = character.repeat(LONG) + "!";
    assertFalse(assertTimeoutPreemptively(LIMIT, () -> step.isValidPatientIdentifierFormat(value)));
  }

  @ParameterizedTest
  @ValueSource(strings = {"a", "1"})
  void isValidNameFormat_LongInvalidValue_IsFast(String character) {
    String value = character.repeat(LONG) + "\n";
    assertFalse(assertTimeoutPreemptively(LIMIT, () -> step.isValidNameFormat(value)));
  }

  /** Compares value, and then each longer value that starts with it. */
  private void compareFrom(String value) {
    assertEquals(FIRST_PATIENT_ID.matcher(value).matches(), step.isValidPatientIdentifierFormat(value),
      () -> "Patient ID " + codes(value));
    assertEquals(FIRST_NAME.matcher(value).matches(), step.isValidNameFormat(value), () -> "Name " + codes(value));
    if (value.length() < LONGEST_COMPARED) {
      CHARACTERS.forEach(character -> compareFrom(value + character));
    }
  }

  private static List<Integer> codes(String value) {
    return value.chars().boxed().toList();
  }
}
