# Core Keeper — private local headless analysis

Run **Core Keeper - Ghidra and Rizin analysis** manually from Actions. The repository is public; the workflow deliberately requires a dedicated Linux x86_64 self-hosted runner with the additional label **corekeeper**. Do not enable arbitrary/untrusted jobs on that runner. It uses the workspace's Ghidra 12.1.4 and Rizin 0.9.1, JDK 21, Python 3.11+ and 7zz/7z. Configure the runner process environment (e.g. runner .env, restart runner after changes):

- COREKEEPER_ARCHIVE: absolute local path to the current CoreKeeper.7z (read only).
- COREKEEPER_REPORT_ROOT: existing private directory outside the checkout, writable by the runner.
- COREKEEPER_BASELINE (optional): absolute path to the older archive.
- COREKEEPER_NATIVE_RVAS (optional): up to 16 comma-separated hexadecimal RVAs for the current lib_burst_generated.dll; only use proven function starts for that exact binary hash.

ChatGPT Library is not mounted in GitHub Actions. Make the archive available locally on the runner first; do not commit or upload it to this public repository. No game data, disassembly, decompiled code or reports are uploaded by the workflow. The Actions summary reports only success/failure; the private report folder contains details. Use an isolated nonprivileged runner for untrusted binary parsing.

The workflow selects only relevant assemblies from the archive, hashes them, records managed type/method/field contracts, and uses Rizin CIL disassembly of bounded relevant method bodies with token annotations. Managed DLLs get Ghidra PE import/inventory (no incorrect x86 disassembly of CIL). Optional native Burst DLL gets Ghidra PE inventory and targeted decompilation when RVAs are provided. Stock Ghidra does not provide a managed CIL decompiler; the IL pass is intentionally independent. No full Burst scan or blind mapping of hashed exports to managed methods. Raw signatures and IL hashes are not normalized for metadata token changes. Exact compatibility and runtime must be validated separately. When a baseline is provided the summary compares selected binary SHA-256 hashes and both contract inventories are retained locally.

The workflow does not change the mod or either existing materialization workflow.
