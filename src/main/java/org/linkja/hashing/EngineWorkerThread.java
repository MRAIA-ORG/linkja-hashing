package org.linkja.hashing;

import org.linkja.hashing.steps.*;

import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;

/**
 * Internal worker class to manage the actual engine
 */
public class EngineWorkerThread implements Callable<List<DataRow>> {
  private List<DataRow> dataRows;
  private boolean runNormalizationStep;
  private EngineParameters.RecordExclusionMode exclusionMode;
  private final List<String> prefixes;
  private final List<String> suffixes;
  private final Map<String, String> genericNames;
  private DateTimeFormatter dateOfBirthFormatter;

  public EngineWorkerThread(List<DataRow> dataRows, boolean runNormalizationStep,
                            EngineParameters.RecordExclusionMode exclusionMode,
                            List<String> prefixes, List<String> suffixes, Map<String, String> genericNames,
                            DateTimeFormatter dateOfBirthFormatter) {
    this.dataRows = new ArrayList<DataRow>(dataRows);
    this.runNormalizationStep = runNormalizationStep;
    this.exclusionMode = exclusionMode;
    this.prefixes = prefixes;
    this.suffixes = suffixes;
    this.genericNames = genericNames;
    this.dateOfBirthFormatter = dateOfBirthFormatter;
  }

  @Override
  public List<DataRow> call() throws Exception {
    ArrayList<IStep> steps = new ArrayList<IStep>();
    steps.add(new ValidationFilterStep(this.dateOfBirthFormatter));
    // The user can configure the system to skip normalization, if they prefer to handle that externally
    if (runNormalizationStep) {
      steps.add(new NameContentStep(this.prefixes, this.suffixes));
      steps.add(new NormalizationStep(this.prefixes, this.suffixes, this.dateOfBirthFormatter));
    }
    // If the user doesn't want exception flags, or has already created them, we are going to skip this step in
    // the processing pipeline.
    // TODO - If the user said they have already provided the exception flag, should we confirm that?
    if (exclusionMode == EngineParameters.RecordExclusionMode.GenerateExclusions) {
      steps.add(new ExclusionStep(new HashMap<>(this.genericNames)));
    }

    // For the initial release, we disabled permuting last names: https://github.com/linkja/linkja-hashing/issues/13
    // TODO: We will want to make this a configuration option in the future
    steps.add(new PermuteStep(false));

    RecordProcessor processor = new RecordProcessor(steps);
    List<DataRow> results = new ArrayList<DataRow>();
    for (DataRow row : this.dataRows) {
      results.add(processor.run(row));
    }
    processor.cleanup();
    return results;
  }

  /**
   * Perform any necessary resource cleanup once the thread is no longer needed.
   */
  public void cleanup() {
  }
}