# Scripting and run-error reference for NexusOrchestrator jobs

## Supported script types and exactly how each is launched
- `powershell`: `pwsh` or `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <script> <args>`. Non-interactive: `Read-Host`, `Get-Credential` and `pause` fail or hang-then-timeout. Use `exit <code>` to set the exit code; an uncaught terminating error gives exit code 1 only if `$ErrorActionPreference = 'Stop'` is set or the script calls `exit`.
- `batch`: `cmd.exe /c <script> <args>` (Windows only). Use `exit /b <code>`. `%1`, `%2` are the arguments; an argument containing spaces or any of `& | < > ^ ( )` is passed in double quotes, so read it as `"%~1"` (the `~` strips the quotes, the outer quotes keep it one value). Batch does not stop on errors by itself; test `if errorlevel 1 exit /b 1`.
- `python`: `<PYTHON_PATH or the scheduler's interpreter> -u <script> <args>`. Output is unbuffered so the live console works. Use `sys.exit(code)`. It is the scheduler's own interpreter unless `PYTHON_PATH` is set in `.env`, so packages must be installed into THAT interpreter.
- `shell` / `bash`: `bash <script> <args>` (Git Bash on Windows via `BASH_PATH`, or the system bash/sh on Linux). `set -euo pipefail` is recommended.
- `perl`: `perl <script> <args>` (`PERL_PATH` in `.env` if not on PATH).
- Sample scripts for each live in the `scripts/` folder (sample_powershell.ps1, sample_python.py, sample_batch.bat, sample_bash.sh, sample_perl.pl, sample_error_job.ps1, sample_file_processor.ps1/.bat, sample_winscp_ftp_poll.ps1).

## How a run is judged
- Exit code 0 = `success`. Any non-zero exit code = `failed` ("Process exited with non-zero exit code N").
- Exceeding the job timeout (default 3600 s, `DEFAULT_JOB_TIMEOUT_SECONDS`) = `timeout`; the whole process tree is killed (exit code -1 or -15).
- Stopped by an operator = `cancelled` (exit code -15). A planned stop or restart of the scheduler service also ends running jobs and records them as `cancelled` ("server shutdown"); they are not re-run automatically.
- Retries: a job with Max Retries set is retried after `failed` and after `timeout`, up to that many times, waiting Retry Delay seconds between attempts. Alerts and On-Failure chains fire only after the last attempt.
- stdout and stderr are both captured into the run log. Secrets from the Vault are redacted in the log.
- Output size: each stream is kept up to 2,000,000 characters (`MAX_JOB_OUTPUT_CHARS` in `.env`, 0 = unlimited). Larger output keeps its start and end, with a line "[NexusOrchestrator] ... N characters of output omitted here" in the middle. While a job runs, the live console shows only the most recent 200,000 characters; the stored log appears when it finishes. For very chatty jobs, write detail to a file and print a summary.

## How a script receives data
- Arguments: the job's Arguments field, with `{{VARIABLE}}` tokens replaced by Global and Customer variables, and runtime-prompt answers.
- Environment variables: runtime prompt answers arrive as `PARAM_<name>` (PowerShell: `$env:PARAM_Name`; Python: `os.environ["PARAM_Name"]`; batch: `%PARAM_Name%`; bash: `$PARAM_Name`). For chained (DAG) jobs, upstream context arrives as `PARAM_UPSTREAM_*`.
- `NEXUS_RUN_AS_USER` is set when the job runs under a Vault domain account. `WINSCP_PATH` is set when WinSCP is found.
- The scheduler's own secrets are NOT visible to scripts: `ENCRYPTION_MASTER_KEY`, `AUTH_SECRET_KEY`, `DATABASE_URL`, `AGENT_SHARED_SECRET`, `DEFAULT_ADMIN_PASSWORD`, SMTP/SMS passwords and API keys are removed from the job's environment. A script that needs a database or mail login must get it from a Vault credential attached to the job.
- Credentials: use the Credential selected on the job (run-as account). Do not hard-code passwords in scripts.

## Typical failures and what they mean
- "PowerShell executable ('pwsh' or 'powershell.exe') was not found": PowerShell is missing from the server; install it or set `POWERSHELL_PATH` in `.env`.
- "Bash interpreter not found on this Windows host": install Git for Windows or set `BASH_PATH`; or target a Linux host.
- "Perl interpreter not found": install Strawberry Perl or set `PERL_PATH`.
- "Batch scripts require a Windows environment": the job runs on a non-Windows host; target a Windows server.
- "Unsupported script type": the job's script type is not one of powershell, batch, python, shell/bash, perl.
- Exit code 1 from PowerShell with "cannot be loaded because running scripts is disabled": the scheduler already passes `-ExecutionPolicy Bypass`; if it still appears, Group Policy (MachinePolicy/UserPolicy scope) overrides it; ask the server team.
- "Access is denied" / `UnauthorizedAccessException` / Windows error 5 / `0x80070005`: the account the job runs as lacks rights on the file, folder, share or registry key. Check which account runs the job (Run-As credential vs the service account) and grant it NTFS and share permissions.
- UNC path works interactively but not in a job, or "logon failure: unknown user name or bad password" (Windows error 1326): a Run-As account whose password changed or expired (check the Vault credential / rotation), or a double-hop problem when running remotely over WinRM (credentials are not forwarded to a second server; use CredSSP, a delegated account, or run the script directly on the file server).
- "The process cannot access the file because it is being used by another process" (error 32) / `PermissionError` (Python) : a file is locked by another process; for drop-folder jobs use the File Arrival trigger, which waits for write-lock stability.
- "The system cannot find the path specified" (error 3) / "cannot find path": wrong path or the working directory differs from interactive use; use absolute paths. Mapped drive letters (Z:) do not exist in service sessions: use UNC paths.
- `'python' is not recognized` / `ModuleNotFoundError`: the job runs under the scheduler's environment, not your login profile; install packages in the interpreter named by `PYTHON_PATH`, or use absolute paths.
- Python `UnicodeEncodeError` in the log: set `PYTHONIOENCODING=utf-8` or avoid special characters in print output.
- WinRM remote failures ("WinRM cannot process the request", "Access is denied", "The client cannot connect to the destination"): the target needs `Enable-PSRemoting`, firewall port 5985/5986 open, and the run-as account in the target's Remote Management Users group; use the FQDN so Kerberos works.
- "Unable to decrypt secret with current encryption master key": a Vault credential (often the job's Run-As account, or a default set on its Client Folder) was saved under a different encryption key than the server uses now, for example after the master key file was replaced or restored. The password cannot be read. Open the credential in the Vault, click Edit, enter the password again and save, or choose a different credential on the job or Client Folder.
- A remote job runs in the wrong place or with the wrong account: the job inherits the Client Folder's default execution mode, target server and Run-As account unless it has its own. Check the Client Folder defaults, and that the job's script type matches the file (Batch for .bat). For a remote .bat give the path as it is on the remote server (D:\Scripts\x.bat), not a \\server\d$ share path.
- Inline (pasted) batch text sent over WinRM runs under cmd on the remote server from a temporary .bat file, so the Run-As account needs write access to its own temp folder there. Its exit code and output come back to the run log.
- SSH remote failures ("Permission denied (publickey,password)", "Connection timed out"): check OpenSSH is running on the target, port 22 is open, and the key/password in the Vault is correct.
- A job fails at once with a message that its Run-As credential is missing or cannot be used: the credential was deleted, or the user who saved the job may not use it. The scheduler no longer falls back to running as the service account. Pick a valid Run-As credential on the job or its Client Folder.
- "Cannot delete: credential is still used by ...": remove it from the listed jobs or Client Folders first.
- Exit code -1 / "Job timed out": the script ran longer than the timeout; raise the job timeout, or find why it hangs (waiting on a prompt, locked file, unreachable network host).
- Job did not run at all: check it is enabled (not PAUSED), its queue/customer folder is not paused, a Maintenance Blackout Window or holiday rule is not holding it, and the queue concurrency (a single-thread queue serialises jobs, so a long job delays the others: status WAITING (QUEUED)). Missed runs after server downtime follow the job's misfire policy.
- Sign-in problems: after too many failures (default 5) an account is locked for the lockout period (default 900 s).

## Scripting guidance the assistant may give
- Help write, review, debug and explain scripts in PowerShell, Python, batch (cmd), bash and Perl intended to run as scheduler jobs: file moves/archiving, FTP/SFTP polling with WinSCP, parsing and transforming CSV/XML/JSON, calling APIs, database queries, log cleanup, report generation, error handling, retry loops, exit codes, logging to stdout, reading `PARAM_*` variables.
- Always end scheduled scripts with an explicit meaningful exit code, write progress to stdout and errors to stderr, never prompt for input, use absolute/UNC paths, and never print secrets.

## Checking a script before it runs
- For scripts typed into the job (Inline Code), the **Check syntax** button under the script box parses the script without running it and lists problems with line numbers (click one to jump to it). The same check runs on save and asks before saving a script with errors.
- PowerShell, Python and Bash/Shell get a real syntax check by the language itself. Windows Batch gets warnings only (unclosed brackets, unbalanced quotes, `goto`/`call` to a missing label) because cmd.exe cannot check a file without running it. Perl is not checked. Scripts kept as files on disk are not checked.
- A pass means the text is well-formed for the interpreter on the scheduler server. It does not prove paths, modules or credentials are right, and a remote target may run a different interpreter version. `{{VARIABLE}}` placeholders are treated as plain words during the check.

## "Ask about this run" button
- When the administrator has enabled it, the Execution Log dialog of a finished run that did not succeed shows an **Ask about this run** button. It sends that run's details and the tail of its output (secrets, SSNs, card-like numbers and e-mail addresses masked) to the help assistant, which explains the likely cause and fix. Users can then ask follow-up questions in the same chat.
- If the button is missing, the feature is turned off on the server (`ASSISTANT_SEND_RUN_LOGS=false`), the run is still running or succeeded, or the user has no access to that Client Folder.
