package org.linkja.hashing;

import java.io.IOException;
import java.io.OutputStream;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import java.util.stream.Collectors;

/**
 * Makes the text of the .meta file, which goes next to a hash file. It gives the program version, the settings that
 * change hash values, and the SHA-256 of the hash file. It holds no salt, private date, key, folder or patient data.
 *
 * <p>The text is UTF-8 with one key=value on each line, LF line ends and sorted keys. java.util.Properties reads it.
 * The checksum finds damage only: a person who changes the hash file can also change the .meta file.
 */
public final class HashFileSidecar {
  /** The .meta file has the name of the hash file plus this text. */
  static final String FILE_SUFFIX = ".meta";

  private static final String SIDECAR_VERSION = "1";
  private static final String HASH_FILE_FORMAT_VERSION = "1";
  private static final String TOOL_NAME = "linkja-hashing";
  // The version when the program does not run from its JAR, e.g. in a unit test.
  private static final String UNPACKAGED = "unpackaged";

  private final String toolVersion;
  // The settings and the digests of the lists, sorted by key. Sites that must match need the same values here.
  private final Map<String, String> settings = new TreeMap<>();

  /**
   * Keeps the settings as they are now. A later change of parameters does not change this object.
   * @param toolVersion The version in the JAR manifest, or null or a blank text when there is none
   */
  public HashFileSidecar(String toolVersion, EngineParameters parameters, ReferenceLists lists) {
    this.toolVersion = toolVersion == null || toolVersion.isBlank() ? UNPACKAGED : toolVersion;
    this.settings.put("record_exclusion_mode", parameters.getRecordExclusionMode().name());
    this.settings.put("run_normalization_step", Boolean.toString(parameters.isRunNormalizationStep()));
    // The order of these two lists stays, because the first match wins.
    this.settings.put("prefixes_sha256", sha256(lists.prefixes()));
    this.settings.put("suffixes_sha256", sha256(lists.suffixes()));
    this.settings.put("generic_names_sha256", sha256(sortedLines(lists.genericNames())));
    this.settings.put("field_ids_sha256", sha256(sortedLines(lists.fieldIds())));
  }

  /** The bytes of the .meta file. Call it when hashFile is final, because the row count update changes the file. */
  byte[] format(Path hashFile) throws IOException {
    Properties properties = new Properties();
    properties.putAll(this.settings);
    properties.setProperty("settings_lists_sha256", sha256(sortedLines(this.settings)));
    properties.setProperty("sidecar_version", SIDECAR_VERSION);
    properties.setProperty("tool_name", TOOL_NAME);
    properties.setProperty("tool_version", this.toolVersion);
    properties.setProperty("hash_file_format_version", HASH_FILE_FORMAT_VERSION);
    properties.setProperty("hash_file_name", hashFile.getFileName().toString());
    properties.setProperty("hash_file_sha256", sha256(hashFile));

    // Properties.store sorts the keys and escapes the values. It also adds a comment line with the time, and uses the
    // line ends of the operating system, so take that line out and end each line with LF.
    StringWriter text = new StringWriter();
    properties.store(text, null);
    return text.toString().lines()
      .filter(line -> !line.startsWith("#"))
      .map(line -> line + "\n")
      .collect(Collectors.joining())
      .getBytes(StandardCharsets.UTF_8);
  }

  private static List<String> sortedLines(Map<String, String> values) {
    return new TreeMap<>(values).entrySet().stream().map(entry -> entry.getKey() + "=" + entry.getValue()).toList();
  }

  /** The SHA-256 of the lines in UTF-8, with LF after each one. */
  private static String sha256(List<String> lines) {
    MessageDigest digest = newSha256();
    for (String line : lines) {
      digest.update((line + "\n").getBytes(StandardCharsets.UTF_8));
    }
    return HexFormat.of().formatHex(digest.digest());
  }

  /** The SHA-256 of all bytes of a file. A hash file can be large, so this does not load it into memory. */
  private static String sha256(Path file) throws IOException {
    MessageDigest digest = newSha256();
    try (OutputStream sink = new DigestOutputStream(OutputStream.nullOutputStream(), digest)) {
      Files.copy(file, sink);
    }
    return HexFormat.of().formatHex(digest.digest());
  }

  private static MessageDigest newSha256() {
    try {
      return MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException exc) {
      throw new IllegalStateException("This Java has no SHA-256", exc);  // Every Java platform must have it
    }
  }
}
