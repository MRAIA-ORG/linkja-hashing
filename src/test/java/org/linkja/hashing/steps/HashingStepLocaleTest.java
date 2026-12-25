package org.linkja.hashing.steps;

import org.junit.jupiter.api.Test;
import org.linkja.hashing.DataRow;
import org.linkja.hashing.Engine;
import org.linkja.hashing.HashParameters;

import java.time.LocalDate;
import java.util.HashMap;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;

class HashingStepLocaleTest {

  private static final HashMap<String, String> FIELD_IDS = new HashMap<String, String>() {{
    put("first_name", "FN");
    put("last_name", "LN");
    put("date_of_birth", "DOB");
    put("social_security_number", "SSN");
    put("patient_id", "PID");
  }};

  @Test
  void patientIDHash_ArabicEgyptDefaultLocaleMatchesEnUs() {
    DataRow enRow = new DataRow();
    enRow.put(Engine.PATIENT_ID_FIELD, "12345");
    enRow.put(Engine.DATE_OF_BIRTH_FIELD, "1950-01-01");
    DataRow arRow = new DataRow();
    arRow.put(Engine.PATIENT_ID_FIELD, "12345");
    arRow.put(Engine.DATE_OF_BIRTH_FIELD, "1950-01-01");

    HashParameters parameters = new HashParameters();
    parameters.setPrivateSalt("9876543210987");
    parameters.setProjectSalt("0123456789123");
    parameters.setSiteId("3");
    parameters.setPrivateDate(LocalDate.parse("2000-01-01"));

    Locale original = Locale.getDefault();
    try {
      Locale.setDefault(Locale.forLanguageTag("en-US"));
      HashingStep enStep = new HashingStep(parameters, FIELD_IDS);
      enStep.cacheConvertedData(enRow);
      String enPidString = enStep.patientIDString(enRow);
      String enPidHash = (String) enStep.patientIDHash(enRow).get(HashingStep.PIDHASH_FIELD);

      Locale.setDefault(Locale.forLanguageTag("ar-EG"));
      HashingStep arStep = new HashingStep(parameters, FIELD_IDS);
      arStep.cacheConvertedData(arRow);
      assertEquals(enPidString, arStep.patientIDString(arRow));
      assertEquals(enPidHash, arStep.patientIDHash(arRow).get(HashingStep.PIDHASH_FIELD));
    } finally {
      Locale.setDefault(original);
    }
  }
}
