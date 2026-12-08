import os, subprocess, time
from pathlib import Path

REPO_URL = "https://github.com/atakankarakas/verify-rust-std.git"
BRANCH = "feat/challenge-25-vecdeque-verifast"
WORK = Path("/content/vrs-ch25")
RESULTS = Path("/content/drive/MyDrive/Colab Notebooks/Kernalith/results")
RESULTS.mkdir(parents=True, exist_ok=True)
LOG_PATH = RESULTS / "ch25_latest.log"

env = os.environ.copy()
env["PATH"] = f"{WORK}/verifast-proofs:{os.path.expanduser('~')}/.cargo/bin:{env.get('PATH', '')}"
env["VFVERSION"] = "26.10"

if not (WORK / ".git").exists():
    subprocess.run(["rm", "-rf", str(WORK)], check=False)
    subprocess.run([
        "git", "clone", "--depth", "1", "--filter=blob:none", "--sparse",
        "--branch", BRANCH, REPO_URL, str(WORK)
    ], check=True)
    subprocess.run([
        "git", "-C", str(WORK), "sparse-checkout", "set",
        "verifast-proofs",
        "library/alloc/src/collections/vec_deque",
        "library/alloc/src/raw_vec",
        "library/alloc/src/vec"
    ], check=True)

last_sha = None
print(f"=== Ch25 VeriFast 26.10 Cloud Worker watching {BRANCH} ===", flush=True)

for tick in range(1800):
    try:
        out = subprocess.check_output(
            ["git", "ls-remote", REPO_URL, f"refs/heads/{BRANCH}"],
            text=True, timeout=15
        ).strip()
        sha = out.split()[0] if out else None
    except Exception as e:
        print(f"[tick {tick}] ls-remote error: {e}", flush=True)
        time.sleep(5)
        continue

    if sha and sha != last_sha:
        last_sha = sha
        t0 = time.time()
        print(f"\n>>> New commit {sha[:10]} — fetching & running VeriFast 26.10...", flush=True)
        subprocess.run(["git", "-C", str(WORK), "fetch", "--depth", "1", "origin", BRANCH], check=False)
        subprocess.run(["git", "-C", str(WORK), "reset", "--hard", "FETCH_HEAD"], check=False)
        subprocess.run(["git", "-C", str(WORK), "clean", "-fd"], check=False)

        vscript = WORK / "verifast-proofs/alloc/collections/vec_deque/mod.rs/verify.sh"
        neg_script = WORK / "verifast-proofs/alloc/collections/vec_deque/mod.rs-negative/verify.sh"
        buf = [f"SHA={sha}\nSTARTED={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n"]

        if vscript.exists():
            p = subprocess.run(
                ["bash", "verify.sh"],
                cwd=str(vscript.parent),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=300
            )
            buf.append(f"=== POSITIVE verify.sh (exit={p.returncode}, {time.time()-t0:.1f}s) ===\n")
            buf.append(p.stdout)
            pos_rc = p.returncode
        else:
            pos_rc = 127
            buf.append("ERROR: verify.sh not found!\n")

        neg_rc = 0
        if pos_rc == 0 and neg_script.exists():
            t1 = time.time()
            pn = subprocess.run(
                ["bash", "verify.sh"],
                cwd=str(neg_script.parent),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=300
            )
            buf.append(f"\n=== NEGATIVE verify.sh (exit={pn.returncode}, {time.time()-t1:.1f}s) ===\n")
            buf.append(pn.stdout)
            neg_rc = pn.returncode

        buf.append(f"\nFINAL_EXIT={pos_rc or neg_rc}\n")
        tmp_log = RESULTS / ".ch25_latest.tmp"
        tmp_log.write_text("".join(buf))
        tmp_log.replace(LOG_PATH)
        print(f"<<< Done {sha[:10]} in {time.time()-t0:.1f}s | pos_rc={pos_rc} neg_rc={neg_rc}", flush=True)
        for line in "".join(buf).splitlines()[-25:]:
            print("  ", line, flush=True)

    time.sleep(4)
