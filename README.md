# linkja-hashing

The data linkage application is designed to disambiguate patients across sites / health systems, with minimal risk from transferring PHI by hashing the patient identifiers with a secured salt and hashing algorithm. Main Components of the application are:
1.	Web based Project, User and Key Manager
2.	Data Standardization, exceptions, and hashing 
3.	Disambiguation / matching

Each component is explained in more detail below:
1.	Web interface for Project, User and Key management - 
This component is designed to manage project specific Salt distribution. It allows the project managers to create projects, add users and authenticate the users. The authenticated users upload their RSA public keys and download the encrypted Salt file. 

2.	Data Standardization, exceptions, and hashing - 
This component includes a data pipeline to digest and validate the data, standardize the data, manage data exceptions, create composite variables from patient identifiers and hash using SHA512 algorithm and Salt

3.	Disambiguation / matching - 
This component allows the aggregator to merge files, disambiguate the hashes and assign Universal patient ID to matching patients


## Building
linkja-hashing has been tested under Java JDK 25 (specifically [Adoptium Temurin JDK](https://adoptium.net/temurin/releases)).  It can be opened from within an IDE like Eclipse or IntelliJ IDEA and compiled, or compiled from the command line using [Maven](https://maven.apache.org/). Maven downloads the linkja-core and linkja-crypto JARs from [linkja-mvn-repo](https://github.com/MRAIA-ORG/linkja-mvn-repo).

The tests call the linkja C library, so compile it first from the `develop` branch of [linkja-crypto](https://github.com/MRAIA-ORG/linkja-crypto). The tests need only the public build. Running the program at a site needs the secret build of the project. The C library needs OpenSSL 3 and CMake (e.g. `brew install openssl@3 cmake`), and CMake needs `JAVA_HOME` set to Java 25. From a linkja-crypto clone beside this one:

```
cmake . -DINCLUDE_SECRETS=OFF -DCMAKE_BUILD_TYPE=Release -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"
make linkjacrypto
```

On Linux, install `libssl-dev cmake` and leave out `-DOPENSSL_ROOT_DIR`.

Then, from this folder:

`mvn clean package -Dnative.lib.dir=../linkja-crypto/target`

This compiles the code, runs all unit tests, and creates an executable JAR file in the `target` folder with all dependency JARs included, e.g. `target/Hashing-1.1.1-jar-with-dependencies.jar`. If you do not give `native.lib.dir`, the tests look for the library in the `lib` folder.

CI runs the same steps on each pull request. See `.github/workflows/ci.yml`.

## Download and check a release
Each release on the [Releases page](https://github.com/MRAIA-ORG/linkja-hashing/releases) holds the program JAR and a `SHA256SUMS` file. The JAR also has a build provenance attestation. It shows that GitHub built the JAR from this repository with `.github/workflows/release.yml`. Check both before you use a release. The commands need the [GitHub CLI](https://cli.github.com/), signed in. Put the release tag in place of `vX.Y.Z`:

```
gh release download vX.Y.Z -R MRAIA-ORG/linkja-hashing -D linkja-hashing-vX.Y.Z
cd linkja-hashing-vX.Y.Z
sha256sum -c SHA256SUMS
gh attestation verify Hashing-X.Y.Z-jar-with-dependencies.jar -R MRAIA-ORG/linkja-hashing
```

Both checks must pass. If one fails, do not use the JAR. On macOS without `sha256sum`, use `shasum -a 256 -c SHA256SUMS`.

The release holds the JAR only. Get the linkja C library separately. It comes from [linkja-crypto](https://github.com/MRAIA-ORG/linkja-crypto), which has no release yet.

The release notes start with the tag message. The tag message names each change that fixes a security problem. Use it to choose between two versions.

To make a release, push an annotated tag that matches the version in `pom.xml`, e.g. `git tag -a vX.Y.Z` and then `git push origin vX.Y.Z`. Release tags start with `v`. The older tags, e.g. `1.1.1`, do not. Name each security fix in the tag message. If the tag is a plain tag, has an empty message, or differs from the version, the release job stops and makes no release.

## Program Use
You can run the executable JAR file (the one including `with-dependencies` in the file name) using the standard Java command:
`java -jar <JAR path>`

For encryption, linkja-hashing uses a special C library (.dll/.dylib/.so, depending on your operating system).  You will need to tell Java where to find this library when you try to run the program.  Otherwise, you will get an error:

```
Exception in thread "main" java.lang.UnsatisfiedLinkError: no linkjacrypto in java.library.path:
```

The library may be placed in any directory found by the Java library path.  If you would like to specify the library, you can include the `-Djava.library.path=` option when running the program.
This can be the same directory as the linkja-hashing JAR file (e.g., `-Djava.library.path=.`).

By default, the program will perform the hashing operations on an input file.  More information about the parameters needed to run hashing is shown below.

If you specify `--version`, the program will display the application version and the signature of the linkja-crypto library that it is using.  

Note that where files are used for input, they can be specified as a relative or absolute path.

The patient file must have one column for each field. If two columns name the same field (e.g. `dob` and `birthdate`, or `ID` twice), the program stops before it writes any output. The accepted names for each field are in `src/main/resources/configuration/canonical-header-names.csv`. Save the file as UTF-8. A byte order mark at the start, e.g. from the Excel file type "CSV UTF-8", is ignored.

### Hashing
Usage: `java -Djava.library.path=. -jar Hashing-X.Y.Z-jar-with-dependencies.jar`

The program is expecting a minimum of four parameters:

```
 -key,--encryptionKey <arg>        Path to the aggregator's public key file, to
                                   encrypt results.
 -salt,--saltFile <arg>            Path to the salt file
 -patient,--patientFile <arg>      Path to the file containing patient data
 -date,--privateDate <arg>         The private date (as MM/DD/YYYY)
```

The private salt and the project salt in the salt file must each have 32 or more characters. If one is shorter, the run stops before it makes an output file.

There are additional optional parameters that you may also specify:

```
 -out,--outDirectory <arg>         The base directory to create output. If not
                                   specified, will use the current directory.
 -delim,--delimiter <arg>          The delimiter used within the patient data
                                   file. Uses a comma "," by default.
```

**Examples:**

Display the version information

```
java -Djava.library.path=. -jar Hashing-X.Y.Z-jar-with-dependencies.jar --version
```

Required parameters specified

```
java -Djava.library.path=. -jar Hashing-X.Y.Z-jar-with-dependencies.jar \
    --encryptionKey ./keys/public.key --saltFile ./data/project1_salt.txt \
    --patientFile ./data/project1_patients.csv --privateDate 01/01/2018
```

Pipe-delimited input file with the output directory set. Make the output folder before the run because the program does not make it. Run `mkdir -p data/output` first.

```
java -Djava.library.path=. -jar Hashing-X.Y.Z-jar-with-dependencies.jar \
    --encryptionKey ./keys/public.key --saltFile ./data/project1_salt.txt \
    --patientFile ./data/project1_patients.csv --privateDate 01/01/2018 \
    --outDirectory ./data/output/ --delimiter '|'
```

#### Output files

Each hashing run writes four files to the output folder:

* `hashes_*.enc`: the encrypted hash file to send to the aggregator.
* `hashes_*.enc.meta`: a small text file about the hash file. Send it together with its `.enc` file. It gives the program version, the settings that change hash values, a SHA-256 checksum of each reference list (e.g. the name prefixes), and the SHA-256 checksum of the hash file. It holds no salt, private date, key, folder or patient data. It is UTF-8 text with one `key=value` on each line.
* `DONOTSEND_crosswalk_*.csv`: a plain-text CSV file with columns `patient_id` and `PIDHASH`. It maps each `patient_id` to its `PIDHASH`.
* `DONOTSEND_invaliddata_*.csv`: a plain-text CSV file that holds rejected rows. Its columns are `row_number`, `patient_id`, `first_name`, `last_name`, `date_of_birth`, `social_security_number`, and `error_description`. If a text value starts with `=`, `+`, `-`, `@`, a tab or a carriage return, the program puts a single quote (`'`) before it, e.g. `-7` becomes `'-7`. This helps to stop a spreadsheet program from running the value as a formula. To find a rejected row in the input file, use `row_number`. The first row after the header is row 1. The crosswalk keeps each `patient_id` as it is.

**Do not send the two `DONOTSEND` files outside your site.** Both are plain text and hold patient data from your site.

To check a hash file for damage, e.g. after a transfer, run `sha256sum` on the `.enc` file (on macOS, `shasum -a 256`). Compare the result with `hash_file_sha256` in the `.meta` file. If the two values differ, do not use the hash file. This finds damage only. It does not show that nobody changed the files on purpose. Two sites that hash with the same settings and lists have the same `settings_lists_sha256`.

On Linux and macOS, only the user who runs the program can read or write the four files (mode `0600`). To let a different user read a file, change its permissions after the run. On Windows, the files get the access rules of the output folder, so limit that folder to the users who need it. Files from earlier versions keep their old permissions.

A run that ends with an `ERROR` line removes the output files it made. If a removal fails, the program prints an `Also failed:` line. If you interrupt a run (e.g. with Ctrl+C), partial files can stay. Do not send them.

#### Run config

You can put all the settings of a run in one run config file, and give only `--config`:

```
java -Djava.library.path=. -jar Hashing-X.Y.Z-jar-with-dependencies.jar --config run.properties
```

The run config is a Java Properties file in UTF-8, one `key=value` on each line:

```properties
# Secrets and keys
site.salt_file=keys/project1_salt.txt
aggregator.public_key=keys/aggregator_public.key
site.private_date=01/01/2018

# The input extract
input.file=data/extract.csv
input.delimiter=,
input.date_format=uuuu/MM/dd
# Only for month names, e.g. 01-Jan-1980
# input.date_locale=en-US

# Column map: linkja field = column name in the input extract
column.patient_id=PAT_ID
column.first_name=GIVEN
column.last_name=SURNAME
column.birth_date=DOB_TXT
column.ssn=SOC

output.directory=out/
```

**Keep the run config as a secret file, the same as the salt file.** It can hold the private date. If you do not want the private date in the file, leave `site.private_date` out and give `--privateDate` on the command line.

Rules:

* The required keys are `site.salt_file`, `aggregator.public_key`, `site.private_date` and `input.file`. Each one can come from the file or from its command-line flag (`--saltFile`, `--encryptionKey`, `--privateDate`, `--patientFile`). If one is missing, the run stops before it makes an output file, and the message names the key.
* A key that is not one of the keys above, e.g. the typo `input.date_fromat`, stops the run, and the message gives the line the key starts on. It names the key only when `=` or `:` follows the key on its line. It never prints the text after the key. So a line with no `=` or `:`, e.g. `site.private_date01/01/2018` or `site.private_date2018 01 01`, is never printed.
* A run config file that is not found or is not UTF-8 stops the run, and the message says which. A folder given as `--config` stops the run, and the message says it must be a file.
* A flag on the command line wins over the same key in the file, e.g. `--delimiter "|"` wins over `input.delimiter=,`.
* `output.directory` and `--outDirectory` are the same setting. Without either, the output goes to the current directory. The output folder must exist before the run because the program does not create it. Create `out` (e.g. `mkdir -p out`) before you run with `output.directory=out/`.
* A relative path is read from the folder where you run `java`. Write paths with `/`. In a Properties file, `\` starts an escape, so `C:\keys\salt.txt` does not read as you expect. `C:/keys/salt.txt` works.
* `input.date_format` is the format of the birth date, as a Java date pattern. Use `uuuu` for the year (e.g. `uuuu/MM/dd`), because the date parser is strict. A time of day after the date is allowed, e.g. `dd/MM/uuuu HH:mm`, and so is a zone offset or zone name, e.g. `uuuu-MM-dd HH:mm XXX`, `uuuu-MM-dd VV` or `uuuu-MM-dd z`. The birth date is the date as written, and the zone is not applied to it. When it is set, only that format is accepted. Without it, the default birth date formats apply. A pattern that cannot read a full date back unchanged stops the run, e.g. `yyyy/MM/dd` or the two-digit year `dd/MM/uu`.
* `input.date_locale` is optional. It is the language of the month names in `input.date_format`, as a BCP 47 language tag, e.g. `en-US`, `fr-FR` or `es-ES`. For example, `input.date_format=dd-MMM-uuuu` with `input.date_locale=en-US` reads `01-Jan-1980` on any computer. Without it, month names read in the language of the computer. A value that is not a language tag (e.g. `en_US`), or `input.date_locale` without `input.date_format`, stops the run before it makes an output file. The program does not check the region. With an unknown region, it uses the month names of the language only, e.g. for `en-UK` (the correct tag is `en-GB`).
* Without `input.date_format`, a birth date reads in any of these formats. Each one can have a time after it, e.g. `2001/2/3 13:02` or `2001/2/3 13:02:03`.
  * `uuuu/M/d`, e.g. `2001/2/3`
  * `uuuu-M-d`, e.g. `2001-2-3`
  * `uuuu M d`, e.g. `2001 2 3`
  * `uuuuMMdd`, e.g. `20010203`
  * `M/d/uuuu`, e.g. `2/3/2001`
  * `M-d-uuuu`, e.g. `2-3-2001`
  * `M d uuuu`, e.g. `2 3 2001`
* The 8 digits of a birth date do not read as `MMdduuuu`, e.g. `02032001` is read as year 0203, month 20, and is rejected.
* A `column.<field>=<header>` key names the column of the input extract that gives the field. The field can be any name in the `alias_name` column of `src/main/resources/configuration/canonical-header-names.csv`, e.g. `column.patient_id`, `column.first_name`, `column.last_name`, `column.birth_date` (or `column.dob`) and `column.ssn`. The field name ignores case, e.g. `column.FIRST_NAME` is the same as `column.first_name`. Header matching ignores case.
* For each field, the `column.` key wins over the fixed header list (`src/main/resources/configuration/canonical-header-names.csv`), even when that list maps the header to another field. The other columns that the list maps to that field are ignored.
* The fixed header list is used only for a field with no `column.` key.
* A column that is neither named by a `column.` key nor in the fixed header list is ignored. So you can use an extract you already have, with extra columns, as it is.
* The column map is applied first. Then, as in every run, two columns that give one field stop the run, e.g. both `ID` and `PATIENT_ID`. To use an extract with both, name the one to use with a `column.` key.
* A `column.` key that names a header the extract does not have stops the run before it makes an output file. The message names the key and the header.
* Two `column.` keys that name one header stop the run, e.g. `column.first_name=GIVEN` and `column.last_name=GIVEN`.
