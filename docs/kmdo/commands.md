# kmdo cli commands

KMDO cli is a command-line interface for Komodo. It lets you patch Discord Phoenix, manage integrations, and run scripts

## commands

`kmdo inspect <phoenix-binary>` runs the installed API matchers and writes the inspection artifacts under `.kmdo/build`.

`kmdo inspect <phoenix-binary> <matcher.kmd>` runs one KMD profile. Development rules can use `select "all"` with `function_start` to list every distinct native function containing a matching string reference. This query mode prints findings without changing the saved patch plan.
