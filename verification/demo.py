import json,os,pathlib,subprocess,sys,uuid,xml.etree.ElementTree as ET
root=pathlib.Path(os.environ["DEMO_WORK_ROOT"])/uuid.uuid4().hex
root.mkdir(parents=True)
env=os.environ.copy();env.update(TEMP=str(root),TMP=str(root),TMPDIR=str(root),PYTEST_ADDOPTS="")
args=[sys.executable,"-B","-m","pytest","-q","-s","test_contract_independent_r2.py","--ds=guardian.testapp.testsettings","-o","addopts=","-o","cache_dir="+str(root/"cache"),"--basetemp",str(root/"pytest"),"--junitxml",str(root/"results.xml")]
run=subprocess.run(args,env=env,capture_output=True,timeout=60)
(root/"stdout.log").write_bytes(run.stdout);(root/"stderr.log").write_bytes(run.stderr);(root/"command.json").write_text(json.dumps({"argv":args,"exit_code":run.returncode}))
labels={"test_two_database_same_ids_are_separate":"Identical IDs stay separate across databases","test_committed_revoke_and_rollback_have_distinct_generations":"Commit and rollback use the correct generation","test_prefetch_publish_race_cannot_erase_new_generation":"Late prefetch preserves the current permission"}
print("Local ORM permission checks",flush=True)
passed=failed=0
for case in ET.parse(root/"results.xml").iter("testcase"):
    bad=case.find("failure") is not None or case.find("error") is not None
    passed+=int(not bad);failed+=int(bad)
    print(("FAIL  " if bad else "PASS  ")+labels.get(case.attrib["name"],case.attrib["name"]),flush=True)
for line in run.stdout.decode("utf8","replace").splitlines():
    if line.startswith("permission_allowed_before="):
        print("Before late publish: allowed",flush=True)
        print("After late publish: denied",flush=True)
print("Passed:",passed," Failed:",failed,flush=True)
raise SystemExit(run.returncode)
