import re

with open("_rag_intermediate_batch_run_output.log", encoding="utf-8") as f:
    orig = f.read()
with open("_rag_intermediate_batch_resume_test_output.log", encoding="utf-8") as f:
    resume = f.read()

orig_final = float(re.search(r"Total spend: \$([\d.]+) of", orig).group(1))
resume_baseline = float(re.search(r"already logged in checkpoint.*?\$([\d.]+)", resume).group(1))
resume_final = float(re.search(r"Total spend: \$([\d.]+) of", resume).group(1))
resume_new = resume_final - resume_baseline

print(f"Original full run total spend: ${orig_final:.4f}")
print(f"Resume-test baseline (cost of first 100, from truncated checkpoint): ${resume_baseline:.4f}")
print(f"Resume-test running_total at end: ${resume_final:.4f}")
print(f"Resume-test NEW spend only (actual extra cost of testing interruption/resume): ${resume_new:.4f}")
print(f"TOTAL real money spent today (original run + resume-test new spend): ${orig_final + resume_new:.4f}")
