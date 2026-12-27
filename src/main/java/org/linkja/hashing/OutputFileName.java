package org.linkja.hashing;

import org.linkja.core.LinkjaException;

import java.nio.file.Path;

/**
 * Keeps each output file directly in the output folder. The file names hold the site ID and the project ID, so an ID
 * such as "../escape" could move a file to another folder. No message here gives the refused value, because a damaged
 * salt file can have a secret salt in the place of the project ID.
 */
final class OutputFileName {
  private OutputFileName() {}

  /**
   * Refuses an ID that is null or not safe in a file name. The rule is the same on every operating system, because the
   * files move between computers. Call it before the ID is in a Path: a NUL character makes Path fail with the full path.
   * @param label What the value is, for the error message, e.g. "site ID"
   */
  static void checkId(String label, String value) throws LinkjaException {
    if (isUnsafe(value)) {
      throw new LinkjaException(String.format("The %s has a character that is not allowed. "
        + "Get a new salt file where it has no /, \\, .. or control character.", label));
    }
  }

  /** The path of fileName in folder. It fails when the name is not safe or the path is not directly in folder. */
  static Path resolve(Path folder, String fileName) throws LinkjaException {
    if (!isUnsafe(fileName)) {
      Path file = folder.resolve(fileName);
      // Compare absolute paths: normalize makes "." an empty path, and a file name alone has no parent.
      Path parent = file.toAbsolutePath().normalize().getParent();
      if (folder.toAbsolutePath().normalize().equals(parent)) {
        return file;
      }
    }
    throw new LinkjaException("The name of an output file leads out of the output folder. "
      + "Get a new salt file with a different site ID or project ID.");
  }

  private static boolean isUnsafe(String value) {
    return value == null || value.contains("/") || value.contains("\\") || value.contains("..")
      || value.chars().anyMatch(Character::isISOControl);
  }
}
