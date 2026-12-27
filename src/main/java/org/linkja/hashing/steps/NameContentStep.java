package org.linkja.hashing.steps;

import org.linkja.hashing.DataRow;
import org.linkja.hashing.Engine;

import java.util.ArrayList;
import java.util.List;

/**
 * Rejects a row whose first or last name has no letter left after normalization, e.g. "MR. 12345".
 *
 * Run this step after ValidationFilterStep, which reads a name with its title and suffix, and before
 * NormalizationStep, so that a rejected row keeps the text of the site.
 */
public class NameContentStep implements IStep {
  private final NormalizationStep normalization;

  /**
   * @param prefixes The prefixes that the normalization step uses
   * @param suffixes The suffixes that the normalization step uses
   */
  public NameContentStep(List<String> prefixes, List<String> suffixes) {
    this.normalization = new NormalizationStep(prefixes, suffixes);
  }

  @Override
  public DataRow run(DataRow row) {
    if (row == null || !row.shouldProcess()) {
      return row;
    }
    row.addCompletedStep(this.getStepName());

    List<String> emptyNames = new ArrayList<>();
    if (isEmpty(row, Engine.FIRST_NAME_FIELD, false)) {
      emptyNames.add("First Name");
    }
    if (isEmpty(row, Engine.LAST_NAME_FIELD, true)) {
      emptyNames.add("Last Name");
    }
    if (!emptyNames.isEmpty()) {
      row.setInvalidReason("The following fields have no letters other than a title or a suffix: "
        + String.join(", ", emptyNames));
    }
    return row;
  }

  private boolean isEmpty(DataRow row, String fieldName, boolean allowSpaces) {
    String normalized = this.normalization.normalizeName((String)row.get(fieldName), allowSpaces);
    return normalized == null || normalized.isEmpty();
  }

  @Override
  public String getStepName() {
    return this.getClass().getSimpleName();
  }

  @Override
  public void cleanup() {}
}
