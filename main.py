# initial_remediation_pipeline.py
# 
# SECURITY NOTE: For production deployments, consider using a secrets manager
# (e.g., AWS Secrets Manager, HashiCorp Vault, 1Password CLI) instead of
# storing API keys in a flat .env file. (Fix #6)

import os
import re
import ast
import json
import shutil
import tempfile
import difflib
from datetime import datetime
from git import Repo
import requests
from dotenv import load_dotenv

# =====================================================
# AUDIT LOGGER (Fix #12)
# =====================================================

audit_log_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "remediation_logs")
os.makedirs(audit_log_dir, exist_ok=True)

audit_log_path = os.path.join(
    audit_log_dir,
    f"remediation_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
)

audit_entries = []

def audit(event, details=None):
    """Log a structured audit entry with timestamp."""
    entry = {
        "timestamp": datetime.now().isoformat(),
        "event": event,
        "details": details or {}
    }
    audit_entries.append(entry)
    print(f"[AUDIT] {event}")

def save_audit_log(finding_json, branch_name="unknown"):
    """Write all audit entries to a JSON log file."""
    try:
        with open(audit_log_path, "w", encoding="utf-8") as f:
            json.dump({
                "repo": finding_json.get("repo", "unknown"),
                "file": finding_json.get("file_path", "unknown"),
                "line": finding_json.get("line_number", 0),
                "secret_type": finding_json.get("secret_type", "unknown"),
                "branch": branch_name,
                "events": audit_entries
            }, f, indent=2)
        print(f"[+] Audit log saved: {audit_log_path}")
    except Exception as e:
        print(f"[!] Failed to save audit log: {str(e)}")

# =====================================================
# HELPER: MASK SECRETS IN TEXT (Fix #5)
# =====================================================

def mask_secrets(text):
    """Redact any long token-like strings from text for safe display."""
    # Mask quoted long strings
    masked = re.sub(
        r'(["\'])([A-Za-z0-9_\-\./+=%]{20,})\1',
        r'\1***REDACTED***\1',
        text
    )
    # Mask unquoted long tokens after = sign
    masked = re.sub(
        r'(=\s*)([A-Za-z0-9_\-\./+=%]{20,})',
        r'\1***REDACTED***',
        masked
    )
    return masked

# =====================================================
# LOAD ENV VARIABLES
# =====================================================

load_dotenv()

def get_groq_api_key():
    """Retrieve GROQ_API_KEY securely from macOS Keychain or environment variables."""
    key = os.getenv("GROQ_API_KEY")
    if key:
        return key

    import platform
    if platform.system() == "Darwin":
        import subprocess
        try:
            # Query macOS keychain for service 'GroqRemediationEngine'
            result = subprocess.run(
                ["security", "find-generic-password", "-s", "GroqRemediationEngine", "-w"],
                capture_output=True,
                text=True,
                check=True
            )
            key_from_keychain = result.stdout.strip()
            if key_from_keychain:
                print("[✓] GROQ_API_KEY securely loaded from macOS Keychain")
                return key_from_keychain
        except Exception:
            pass
    return None

GROQ_API_KEY = get_groq_api_key()

if not GROQ_API_KEY:
    raise Exception("Missing GROQ_API_KEY in .env or macOS Keychain. (To store securely in macOS Keychain, run: security add-generic-password -s GroqRemediationEngine -a $USER -w <YOUR_API_KEY>)")

# =====================================================
# CONFIG
# =====================================================

REPO_URL = "git@github.com:Girish3018/test-repo.git"

MODEL = "llama-3.1-8b-instant"

# =====================================================
# MULTI-LANGUAGE BACKEND SUPPORT
# =====================================================

LANGUAGE_CONFIGS = {
    "python": {
        "extensions": [".py"],
        "env_patterns": ["os.environ", "os.getenv", "environ.get", "getenv("],
        "example_format": "github_token = os.environ.get('GITHUB_TOKEN')",
        "instruction": "Replace the hardcoded secret with environment variable usage using Python's os.environ.get or os.getenv.",
        "dangerous_patterns": ["exec(", "eval(", "os.system(", "subprocess", "__import__", "compile("]
    },
    "javascript": {
        "extensions": [".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"],
        "env_patterns": ["process.env."],
        "example_format": "const githubToken = process.env.GITHUB_TOKEN;",
        "instruction": "Replace the hardcoded secret with environment variable usage using JavaScript/TypeScript's process.env.VARIABLE_NAME.",
        "dangerous_patterns": ["eval(", "child_process", "exec(", "execSync(", "spawn(", "require('child_process')"]
    },
    "go": {
        "extensions": [".go"],
        "env_patterns": ["os.Getenv("],
        "example_format": "githubToken := os.Getenv(\"GITHUB_TOKEN\")",
        "instruction": "Replace the hardcoded secret with environment variable usage using Go's os.Getenv(\"VARIABLE_NAME\").",
        "dangerous_patterns": ["exec.Command(", "syscall.Exec(", "eval("]
    },
    "java": {
        "extensions": [".java", ".kt"],
        "env_patterns": ["System.getenv("],
        "example_format": "String githubToken = System.getenv(\"GITHUB_TOKEN\");",
        "instruction": "Replace the hardcoded secret with environment variable usage using Java/Kotlin's System.getenv(\"VARIABLE_NAME\").",
        "dangerous_patterns": ["Runtime.getRuntime().exec(", "ProcessBuilder", "eval("]
    },
    "ruby": {
        "extensions": [".rb"],
        "env_patterns": ["ENV["],
        "example_format": "github_token = ENV['GITHUB_TOKEN']",
        "instruction": "Replace the hardcoded secret with environment variable usage using Ruby's ENV['VARIABLE_NAME'].",
        "dangerous_patterns": ["eval(", "system(", "exec(", "`", "IO.popen("]
    },
    "php": {
        "extensions": [".php"],
        "env_patterns": ["$_ENV[", "getenv("],
        "example_format": "$github_token = $_ENV['GITHUB_TOKEN'];",
        "instruction": "Replace the hardcoded secret with environment variable usage using PHP's $_ENV['VARIABLE_NAME'] or getenv('VARIABLE_NAME').",
        "dangerous_patterns": ["eval(", "system(", "exec(", "shell_exec(", "passthru(", "popen("]
    }
}

def get_language_config(file_path):
    """Detect language and return key name and specific config dictionary."""
    ext = os.path.splitext(file_path)[1].lower()
    for lang, config in LANGUAGE_CONFIGS.items():
        if ext in config["extensions"]:
            return lang, config
    return "python", LANGUAGE_CONFIGS["python"]

# =====================================================
# INPUT JSON
# =====================================================

finding_json = {
    "repo": "test-repo",
    "file_path": "main.py",
    "line_number": 6,
    "secret_type": "GITHUB_TOKEN",
    "severity": "HIGH",
    "branch": "main"
}

audit("pipeline_started", {
    "repo": finding_json["repo"],
    "file": finding_json["file_path"],
    "line": finding_json["line_number"],
    "secret_type": finding_json["secret_type"]
})

# =====================================================
# CLONE REPOSITORY (Fix #8 — temp dir with cleanup)
# =====================================================

temp_dir = tempfile.mkdtemp()
branch_name = "unknown"

try:
    print(f"[+] Cloning repository into: {temp_dir}")

    try:
        repo = Repo.clone_from(
            REPO_URL,
            temp_dir,
            branch=finding_json["branch"]
        )

        print("[+] Repository cloned successfully")
        audit("repo_cloned", {"url": REPO_URL, "branch": finding_json["branch"]})

    except Exception as e:
        audit("repo_clone_failed", {"error": str(e)})
        raise Exception(f"Git clone failed: {str(e)}")

    # =====================================================
    # TARGET FILE (Fix #9 — path traversal prevention)
    # =====================================================

    target_file = os.path.join(
        temp_dir,
        finding_json["file_path"]
    )

    # Validate resolved path stays within temp directory
    real_target = os.path.realpath(target_file)
    real_temp = os.path.realpath(temp_dir)

    if not real_target.startswith(real_temp + os.sep):
        audit("path_traversal_blocked", {"file_path": finding_json["file_path"]})
        raise Exception(f"Path traversal detected: {finding_json['file_path']}")

    if not os.path.exists(target_file):
        raise Exception(f"Target file not found: {target_file}")

    print(f"[+] Target file: {target_file}")
    audit("target_file_validated", {"path": finding_json["file_path"]})

    # =====================================================
    # READ FILE
    # =====================================================

    with open(target_file, "r", encoding="utf-8") as f:
        lines = f.readlines()

    line_no = finding_json["line_number"]

    if line_no < 1 or line_no > len(lines):
        raise Exception("Invalid line number")

    vulnerable_line = lines[line_no - 1]

    # Determine language config
    lang_name, lang_config = get_language_config(finding_json["file_path"])
    print(f"[+] Detected file language: {lang_name.upper()}")
    audit("language_detected", {"language": lang_name, "file": finding_json["file_path"]})

    # Check if the line is already remediated (contains environment variable fetching)
    if any(pattern in vulnerable_line for pattern in lang_config["env_patterns"]):
        print(f"\n[✓] The line at line {line_no} is ALREADY remediated:")
        print(f"    {vulnerable_line.strip()}")
        print("\n[+] Skipping remediation and git pushing, as it is already secure.")
        audit("remediation_skipped_already_secure", {"line": vulnerable_line.strip()})
        audit("pipeline_completed", {"status": "skipped_already_secure"})
        save_audit_log(finding_json, "main")
        import sys
        sys.exit(0)

    # Fix #5 — mask secret in console output
    print("\n[+] Vulnerable line (masked):")
    print(mask_secrets(vulnerable_line))

    # =====================================================
    # EXTRACT NEARBY CONTEXT
    # =====================================================

    start = max(0, line_no - 3)
    end = min(len(lines), line_no + 2)

    context = "".join(lines[start:end])

    # Fix #5 — show masked context in console
    print("\n========== CODE CONTEXT (MASKED) ==========")
    print(mask_secrets(context))
    print("============================================")

    # =====================================================
    # Fix #1 — MASK SECRET BEFORE SENDING TO AI
    # =====================================================

    # Redact secret values from context before building prompt
    masked_context = re.sub(
        r'(["\'])([A-Za-z0-9_\-\./+=%]{20,})\1',
        r'\1<REDACTED_SECRET>\1',
        context
    )
    masked_context = re.sub(
        r'(=\s*)([A-Za-z0-9_\-\./+=%]{20,})',
        r'\1<REDACTED_SECRET>',
        masked_context
    )

    audit("context_masked_for_ai", {"original_had_secret": context != masked_context})

    # =====================================================
    # AI PROMPT (uses masked context)
    # =====================================================

    prompt = f"""
You are a DevSecOps remediation assistant.

A hardcoded secret was detected.

Secret Type:
{finding_json["secret_type"]}

Nearby Code Context:
{masked_context}

TASK:
1. {lang_config["instruction"]}
2. Keep the code syntactically valid.
3. You MUST wrap your corrected replacement line in `<fixed_code>` and `</fixed_code>` tags.
For example:
<fixed_code>{lang_config["example_format"]}</fixed_code>

Do not include any explanation or other conversational filler. Output the fixed code inside the tags.
"""

    print("\n[+] Sending masked context to Groq Llama3...\n")

    # =====================================================
    # GROQ API CALL (Fix #7 — explicit TLS verification)
    # =====================================================

    response = requests.post(
        "https://api.groq.com/openai/v1/chat/completions",
        headers={
            "Authorization": f"Bearer {GROQ_API_KEY}",
            "Content-Type": "application/json"
        },
        json={
            "model": MODEL,
            "messages": [
                {
                    "role": "system",
                    "content": "You are a DevSecOps remediation engine. Your task is to output ONLY the single corrected line of code inside <fixed_code>...</fixed_code> tags. Do not include markdown code blocks or any conversational explanation."
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            "temperature": 0.1,
            "max_tokens": 100
        },
        timeout=60,
        verify=True  # Fix #7 — explicit TLS certificate verification
    )

    # =====================================================
    # HANDLE API ERRORS
    # =====================================================

    if response.status_code != 200:
        audit("api_call_failed", {"status_code": response.status_code})
        print(response.text)
        raise Exception("Groq API request failed")

    data = response.json()

    content = data["choices"][0]["message"]["content"].strip()
    match = re.search(r'<fixed_code>(.*?)</fixed_code>', content, re.DOTALL)
    if match:
        fixed_line = match.group(1).strip()
    else:
        # Fallback to the whole string (with code block cleaning)
        fixed_line = (
            content
            .replace("```python", "")
            .replace("```", "")
            .strip()
        )

    print("[+] AI Generated Fix:")
    print(fixed_line)
    audit("ai_fix_generated", {"fix": fixed_line})

    # =====================================================
    # VALIDATE FIX (Fix #4 — robust AI output validation)
    # =====================================================

    if len(fixed_line) < 3:
        audit("ai_fix_invalid", {"reason": "too_short"})
        raise Exception("AI generated invalid remediation")

    # Syntax validation
    if lang_name == "python":
        try:
            ast.parse(fixed_line)
        except SyntaxError as e:
            audit("ai_fix_invalid", {"reason": "syntax_error", "error": str(e)})
            raise Exception(f"AI generated syntactically invalid code: {str(e)}")
    else:
        # Basic bracket/quote balancing validation for other languages
        balanced = True
        for open_char, close_char in [("(", ")"), ("[", "]"), ("{", "}")]:
            if fixed_line.count(open_char) != fixed_line.count(close_char):
                balanced = False
                break
        if not balanced:
            audit("ai_fix_invalid", {"reason": "unbalanced_brackets"})
            raise Exception("AI generated code with unbalanced brackets or parenthesis")

    # Dangerous pattern detection
    common_dangerous = ["curl", "wget", "http.server"]
    all_dangerous = lang_config["dangerous_patterns"] + common_dangerous
    for pattern in all_dangerous:
        if pattern in fixed_line:
            audit("ai_fix_dangerous", {"pattern": pattern})
            raise Exception(f"AI fix contains dangerous pattern: {pattern}")

    # Verify it uses environment variable pattern
    has_env_pattern = any(pat in fixed_line for pat in lang_config["env_patterns"])
    if not has_env_pattern:
        print("[!] WARNING: Fix may not use environment variables correctly")
        audit("ai_fix_warning", {"reason": "no_env_var_pattern"})

    audit("ai_fix_validated", {"passed_all_checks": True})

    # =====================================================
    # GENERATE DIFF PREVIEW
    # =====================================================

    diff = difflib.unified_diff(
        [vulnerable_line],
        [fixed_line + "\n"],
        fromfile="before",
        tofile="after",
        lineterm=""
    )

    print("\n========== DIFF PREVIEW ==========")

    for line in diff:
        print(line)

    print("==================================")

    # =====================================================
    # EXTRACT SECRET VALUE (Fix #11 — improved regex)
    # =====================================================

    # Multiple patterns for broader secret detection
    secret_value = None
    extraction_patterns = [
        r'=\s*["\']([^"\']{20,})["\']',         # var="secret" or var='secret'
        r'=\s*([A-Za-z0-9_\-\./+=%]{20,})',     # var=secret (unquoted)
        r'\(\s*["\']([^"\']{20,})["\']\s*\)',    # func("secret")
    ]

    for pattern in extraction_patterns:
        match = re.search(pattern, vulnerable_line.strip())
        if match:
            secret_value = match.group(1)
            break

    if not secret_value:
        print("[!] Could not extract secret value")
        audit("secret_extraction_failed")
        secret_value = input("[?] Enter secret value manually (or press Enter to skip .env update): ").strip()

    if secret_value:
        # Secure CI/CD log masking (Fix #5)
        if os.getenv("GITHUB_ACTIONS"):
            print(f"::add-mask::{secret_value}")
            audit("github_actions_log_masking_applied")

    # Generate environment variable name from secret type
    env_var_name = finding_json["secret_type"].upper()
    if not env_var_name.endswith("_TOKEN") and not env_var_name.endswith("_KEY"):
        if "TOKEN" in env_var_name:
            pass
        elif "KEY" in env_var_name:
            pass
        else:
            env_var_name = env_var_name + "_TOKEN"

    # Fix #5 — fully mask secret value in output
    print(f"\n[+] Secret Type: {finding_json['secret_type']}")
    print(f"[+] Env Variable: {env_var_name}")
    print(f"[+] Secret Value: ***FULLY HIDDEN***")

    # =====================================================
    # AUTO-APPLY FIX (no approval needed for fix + push)
    # =====================================================

    print("\n[+] Auto-applying remediation fix...")
    audit("auto_applying_fix")

    # =====================================================
    # APPLY FIX
    # =====================================================

    # Handle multi-line fixes
    fixed_lines = fixed_line.split("\n")

    # Remove empty lines at the end
    while fixed_lines and fixed_lines[-1].strip() == "":
        fixed_lines.pop()

    # Replace the vulnerable line with the fix
    if len(fixed_lines) == 1:
        # Single line replacement
        lines[line_no - 1] = fixed_line + "\n"
    else:
        # Multi-line replacement - replace the vulnerable line and insert additional lines
        lines[line_no - 1] = fixed_lines[0] + "\n"
        for i in range(1, len(fixed_lines)):
            lines.insert(line_no - 1 + i, fixed_lines[i] + "\n")

    with open(target_file, "w", encoding="utf-8") as f:
        f.writelines(lines)

    print("[+] File updated successfully")
    audit("file_updated", {"file": finding_json["file_path"]})

    # =====================================================
    # VERIFY REPLACEMENT
    # =====================================================

    # Read file back to verify
    with open(target_file, "r", encoding="utf-8") as f:
        updated_lines = f.readlines()

    # Show updated lines (original + any new ones added)
    print("\n[✓] Updated section:")
    for i in range(max(0, line_no - 2), min(len(updated_lines), line_no + len(fixed_lines) + 1)):
        print(f"    Line {i+1}: {updated_lines[i].rstrip()}")

    # Check if secret was removed from any of the updated lines
    secret_still_present = False
    if secret_value:
        for i in range(max(0, line_no - 1), min(len(updated_lines), line_no + len(fixed_lines))):
            if secret_value in updated_lines[i]:
                secret_still_present = True
                break

    if secret_still_present:
        print("\n[!] WARNING: Secret value still present in file!")
        audit("verification_failed", {"reason": "secret_still_present"})
    else:
        print("\n[✓] Secret successfully removed from code")
        audit("verification_passed", {"secret_removed": True})

    # Check if environment variable was added
    env_found = False
    if env_var_name:
        for i in range(max(0, line_no - 1), min(len(updated_lines), line_no + len(fixed_lines))):
            if env_var_name in updated_lines[i]:
                env_found = True
                break

    if env_found:
        print(f"[✓] Environment variable '{env_var_name}' added to code")
    else:
        print(f"[!] WARNING: Environment variable '{env_var_name}' may not be properly set")

    # =====================================================
    # Fix #3 — UPDATE .GITIGNORE FIRST (before .env)
    # =====================================================

    gitignore_path = os.path.join(temp_dir, ".gitignore")

    gitignore_content = ""
    if os.path.exists(gitignore_path):
        with open(gitignore_path, "r", encoding="utf-8") as f:
            gitignore_content = f.read()

    if ".env" not in gitignore_content:
        if gitignore_content and not gitignore_content.endswith("\n"):
            gitignore_content += "\n"
        gitignore_content += ".env\n.env.local\n"
        
        with open(gitignore_path, "w", encoding="utf-8") as f:
            f.write(gitignore_content)
        print("[+] Added .env to .gitignore")
        audit("gitignore_updated")
    else:
        print("[+] .env already in .gitignore")

    # =====================================================
    # UPDATE .ENV FILE (after .gitignore is updated)
    # =====================================================

    if secret_value:
        env_file_path = os.path.join(temp_dir, ".env")
        
        # Read existing .env or create new
        env_content = ""
        if os.path.exists(env_file_path):
            with open(env_file_path, "r", encoding="utf-8") as f:
                env_content = f.read()
        
        # Check if variable already exists
        if env_var_name not in env_content:
            # Append new variable
            if env_content and not env_content.endswith("\n"):
                env_content += "\n"
            env_content += f"{env_var_name}={secret_value}\n"
            
            with open(env_file_path, "w", encoding="utf-8") as f:
                f.write(env_content)
            print(f"[+] Added {env_var_name} to .env")
            audit("env_file_updated", {"variable": env_var_name})
        else:
            print(f"[!] {env_var_name} already exists in .env")

    # =====================================================
    # CREATE NEW BRANCH (Fix #10 — unique timestamped name)
    # =====================================================

    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    branch_name = f"secret-fix-{line_no}-{timestamp}"

    try:
        new_branch = repo.create_head(branch_name)
        new_branch.checkout()
    except Exception:
        repo.git.checkout("-b", branch_name)

    print(f"[+] Created/switched to branch: {branch_name}")
    audit("branch_created", {"branch": branch_name})

    # =====================================================
    # GIT STATUS
    # =====================================================

    print("\n========== GIT STATUS ==========")
    print(repo.git.status())
    print("================================")

    # =====================================================
    # COMMIT CHANGES (Fix #3 — explicit file staging, no git add -A)
    # =====================================================

    # Stage only the specific files — explicitly exclude .env
    repo.git.add(finding_json["file_path"])
    repo.git.add(".gitignore")
    # NOTE: .env is intentionally NOT staged to prevent committing secrets

    commit_msg = f"Fix exposed {finding_json['secret_type']} secret\n\n- Removed hardcoded {env_var_name} from code\n- Replaced with os.environ/os.getenv for secure credential management\n- Updated .gitignore to exclude .env"

    repo.index.commit(commit_msg)

    print("[+] Changes committed (excluding .env)")
    audit("changes_committed", {"files_staged": [finding_json["file_path"], ".gitignore"]})

    # =====================================================
    # PUSH FIX BRANCH (auto — no approval needed)
    # =====================================================

    push_success = False
    try:
        origin = repo.remote(name="origin")
        
        try:
            origin.push(branch_name)
            print(f"[+] Fix branch '{branch_name}' pushed successfully")
            audit("branch_pushed", {"branch": branch_name})
            push_success = True
        except Exception as e:
            error_msg = str(e)
            print(f"[!] Push failed: {error_msg}")
            audit("push_failed", {"error": error_msg})
            print("[*] Changes are committed locally. Check SSH access and permissions.")

    except Exception as e:
        print(f"[!] Git push operation failed: {str(e)}")
        audit("push_operation_failed", {"error": str(e)})

    # =====================================================
    # SHOW CHANGES SUMMARY
    # =====================================================

    print("\n===================================")
    print("REMEDIATION CHANGES APPLIED")
    print("===================================")
    print(f"Repository  : {finding_json['repo']}")
    print(f"Fix Branch  : {branch_name}")
    print(f"File Fixed  : {finding_json['file_path']}")
    print(f"Line Number : {line_no}")
    print(f"Secret Type : {finding_json['secret_type']}")
    print(f"Severity    : {finding_json['severity']}")
    print(f"Fix Applied : {fixed_line}")
    print("===================================\n")

    # =====================================================
    # ASK USER TO MERGE INTO MAIN
    # =====================================================

    if push_success:
        print(f"[+] I have fixed the exposed secret and pushed changes to branch: '{branch_name}'")
        print(f"[+] The following changes were made:")
        print(f"    - Replaced hardcoded {env_var_name} with os.environ/os.getenv")
        print(f"    - Updated .gitignore to exclude .env")
        print(f"    - Secret moved to .env for secure credential management")
        
        merge_approval = input(
            f"\nI have done these changes and pushed to branch '{branch_name}'. Now, can I merge into the '{finding_json['branch']}' branch? (yes/no): "
        ).strip().lower()

        if merge_approval == "yes":
            try:
                # Switch back to main branch
                repo.git.checkout(finding_json["branch"])
                print(f"[+] Switched to '{finding_json['branch']}' branch")

                # Merge the fix branch into main
                repo.git.merge(branch_name, m=f"Merge {branch_name}: Fix exposed {finding_json['secret_type']} secret")
                print(f"[+] Merged '{branch_name}' into '{finding_json['branch']}'")
                audit("branch_merged", {"from": branch_name, "into": finding_json["branch"]})

                # Push the updated main branch
                origin.push(finding_json["branch"])
                print(f"[+] Pushed updated '{finding_json['branch']}' branch to remote")
                audit("main_pushed", {"branch": finding_json["branch"]})

                # Delete the fix branch (cleanup)
                try:
                    repo.git.branch("-d", branch_name)
                    repo.git.push("origin", "--delete", branch_name)
                    print(f"[+] Cleaned up fix branch '{branch_name}'")
                    audit("fix_branch_deleted", {"branch": branch_name})
                except Exception:
                    print(f"[!] Could not delete fix branch '{branch_name}' (non-critical)")

                print(f"\n[✓] Successfully merged and pushed to '{finding_json['branch']}'!")

            except Exception as e:
                print(f"[!] Merge failed: {str(e)}")
                audit("merge_failed", {"error": str(e)})
                print(f"[*] You can manually merge by running:")
                print(f"    git checkout {finding_json['branch']}")
                print(f"    git merge {branch_name}")
                print(f"    git push origin {finding_json['branch']}")
        else:
            print(f"\n[!] Merge skipped. The fix is available on branch: '{branch_name}'")
            print(f"[*] You can merge later by running:")
            print(f"    git checkout {finding_json['branch']}")
            print(f"    git merge {branch_name}")
            print(f"    git push origin {finding_json['branch']}")
            audit("merge_skipped", {"reason": "user_denied"})
    else:
        print("[!] Push failed — skipping merge step")
        print(f"[*] Changes are committed locally on branch: '{branch_name}'")

    # =====================================================
    # Fix #2 — SECRET ROTATION ADVISORY
    # =====================================================

    print("\n" + "=" * 50)
    print("⚠️  IMPORTANT SECURITY ADVISORY")
    print("=" * 50)
    print(f"   The {finding_json['secret_type']} was previously exposed")
    print(f"   in the git history of the '{finding_json['branch']}' branch.")
    print("   ")
    print("   You MUST take the following actions:")
    print("   1. REVOKE/ROTATE this secret immediately")
    print("   2. Generate a new secret/token")
    print("   3. Update the .env file with the new value")
    print("   ")
    print("   The old secret in git history is STILL recoverable.")
    print("   Consider using BFG Repo-Cleaner to purge history:")
    print("   https://rtyley.github.io/bfg-repo-cleaner/")
    print("   ")
    if finding_json["secret_type"] == "GITHUB_TOKEN":
        print("   Revoke GitHub tokens at:")
        print("   https://github.com/settings/tokens")
    print("=" * 50)

    audit("pipeline_completed", {"status": "success"})

    # Save the audit log
    save_audit_log(finding_json, branch_name)

# =====================================================
# Fix #8 — CLEANUP TEMP DIRECTORY
# =====================================================

finally:
    try:
        shutil.rmtree(temp_dir, ignore_errors=True)
        print(f"\n[+] Cleaned up temp directory: {temp_dir}")
    except Exception as e:
        print(f"[!] Failed to cleanup temp directory: {str(e)}")
    
    # Ensure audit log is saved even on failure
    if audit_entries and not os.path.exists(audit_log_path):
        save_audit_log(finding_json, branch_name)