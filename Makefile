GPRBUILD ?= gprbuild
PYTHON ?= python3
ADAMUTANT ?= adamutant

MUTATION_BASE ?= origin/main
# A directory for GNATprove's proof cache (--memcached-server=file:...):
# results of unchanged proof goals are taken from it instead of the provers.
# Empty means no cache.
PROOF_CACHE ?=
# The provers' steps limit (--steps; 0 for none). A goal stops at the same
# point under any load, and one that a mutant makes fail stops there rather
# than at the time limit, which GNATprove 16.1 overruns about fourfold when
# it uses the proof cache. The most steps any check took without a limit,
# on GitHub Actions, was 930,070 (Z3), so every check that proved without
# it still proves. The cache keys hold it, so tests/mutant_prove.py reads it
# from here.
PROOF_STEPS ?= 1000000
# The report: "statistics" adds each check's provers, time and steps, which
# tests/proof_steps.py sums up.
PROOF_REPORT ?= all
# Source files to prove alone (gnatprove -u); the whole project when empty.
PROOF_UNITS ?=

.PHONY: all build test integration transport-test unicode-test ntlm-test crypto-test aes-test cmac-test ccm-test gcm-test kdf-test sha1-test kerberos-crypto-test kerberos-message-test kerberos-exchange-test kerberos-logon-test ntlm-client-test kerberos-client-test transfer-test links-test shares-test signing-test clock-test check stack-check clean example prove mutation mutation-diff

all: build

build:
	$(GPRBUILD) -p -P smb.gpr

example:
	$(GPRBUILD) -p -P smb_example.gpr

test:
	$(GPRBUILD) -p -P smb_tests.gpr
	./build/bin/test_suite
	./build/bin/spec_test

integration: test
	$(PYTHON) tests/transport_integration.py
	$(PYTHON) tests/samba_integration.py
	ADASMB_SMB311_ONLY=1 $(PYTHON) tests/samba_integration.py
	ADASMB_SMB311_ONLY=1 ADASMB_SMB_ENCRYPT=default $(PYTHON) tests/samba_integration.py
	ADASMB_SMB311_ONLY=1 ADASMB_SMB_ENCRYPT=required $(PYTHON) tests/samba_integration.py
	$(PYTHON) tests/samba_dc_integration.py

unicode-test:
	$(GPRBUILD) -p -P smb_tests.gpr unicode_probe.adb
	$(PYTHON) tests/unicode_conformance.py

ntlm-test:
	$(GPRBUILD) -p -P smb_tests.gpr ntlm_av_probe.adb
	$(PYTHON) tests/ntlm_av_conformance.py
	$(PYTHON) tests/ntlm_challenge_fields.py

crypto-test:
	$(GPRBUILD) -p -P smb_tests.gpr crypto_probe.adb
	$(PYTHON) tests/crypto_conformance.py

aes-test:
	$(GPRBUILD) -p -P smb_tests.gpr crypto_probe.adb
	$(PYTHON) tests/aes_conformance.py

cmac-test:
	$(GPRBUILD) -p -P smb_tests.gpr crypto_probe.adb
	$(PYTHON) tests/cmac_conformance.py

ccm-test:
	$(GPRBUILD) -p -P smb_tests.gpr crypto_probe.adb
	$(PYTHON) tests/ccm_conformance.py

gcm-test:
	$(GPRBUILD) -p -P smb_tests.gpr crypto_probe.adb
	$(PYTHON) tests/gcm_conformance.py

kdf-test:
	$(GPRBUILD) -p -P smb_tests.gpr crypto_probe.adb
	$(PYTHON) tests/kdf_conformance.py

sha1-test:
	$(GPRBUILD) -p -P smb_tests.gpr crypto_probe.adb
	$(PYTHON) tests/sha1_conformance.py

kerberos-crypto-test:
	$(GPRBUILD) -p -P smb_tests.gpr crypto_probe.adb
	$(PYTHON) tests/kerberos_crypto_conformance.py

kerberos-message-test:
	$(GPRBUILD) -p -P smb_tests.gpr kerberos_probe.adb
	$(PYTHON) tests/kerberos_message_conformance.py

kerberos-exchange-test:
	$(GPRBUILD) -p -P smb_tests.gpr kerberos_probe.adb
	$(PYTHON) tests/kerberos_exchange_conformance.py

kerberos-logon-test:
	$(GPRBUILD) -p -P smb_tests.gpr kerberos_probe.adb
	$(PYTHON) tests/kerberos_logon_conformance.py

ntlm-client-test:
	$(GPRBUILD) -p -P smb_tests.gpr kerberos_client.adb
	$(PYTHON) tests/ntlm_integration.py

kerberos-client-test:
	$(GPRBUILD) -p -P smb_tests.gpr kerberos_client.adb
	$(PYTHON) tests/kerberos_integration.py

transfer-test:
	$(GPRBUILD) -p -P smb_tests.gpr transfer_client.adb
	$(PYTHON) tests/transfer_integration.py

links-test:
	$(GPRBUILD) -p -P smb_tests.gpr path_client.adb
	$(PYTHON) tests/links_integration.py

shares-test:
	$(GPRBUILD) -p -P smb_tests.gpr path_client.adb
	$(PYTHON) tests/shares_integration.py

signing-test:
	$(GPRBUILD) -p -P smb_tests.gpr crypto_probe.adb
	$(PYTHON) tests/signing_conformance.py

clock-test:
	$(GPRBUILD) -p -P smb_tests.gpr clock_probe.adb
	$(PYTHON) tests/clock_conformance.py

transport-test:
	$(GPRBUILD) -p -P smb_tests.gpr transport_client.adb
	$(PYTHON) tests/transport_integration.py

# The second build is Ada 2012, as a caller's project is by default: the
# compiler then reads the library's specs, and with -cargs its bodies, in that
# mode, so a unit that uses Ada 2022 has to say so itself (pragma Ada_2022).
# "all" leaves contracts.adc out, which could set the mode for every unit.
check: stack-check
	$(GPRBUILD) -p -P smb.gpr -cargs:Ada -gnatwe
	$(GPRBUILD) -p -P smb.gpr -XADASMB_CONTRACT_CHECKS=all --subdirs=ada2012 -cargs:Ada -gnatwe -gnat2012
	$(GPRBUILD) -p -P smb_tests.gpr -cargs:Ada -gnatwe
	$(GPRBUILD) -p -P smb_example.gpr -cargs:Ada -gnatwe
	$(PYTHON) tests/check_sources.py

# The budget of the library build, then the frames of single subprograms,
# which inlining would merge. The third build checks every contract at run
# time (contracts.adc), and its postconditions keep copies of their 'Old
# values. The last is a program that uses the library.
stack-check:
	$(GPRBUILD) -p -P smb.gpr --subdirs=stack-usage -cargs:Ada -fcallgraph-info=su
	$(PYTHON) tests/check_stack_usage.py --budget build/obj/stack-usage
	$(GPRBUILD) -p -P smb.gpr --subdirs=stack-usage-frames -cargs:Ada -fcallgraph-info=su -fno-inline
	$(PYTHON) tests/check_stack_usage.py build/obj/stack-usage-frames
	$(GPRBUILD) -p -P smb.gpr -XADASMB_CONTRACT_CHECKS=all --subdirs=stack-usage-all -cargs:Ada -fcallgraph-info=su -fno-inline
	$(PYTHON) tests/check_stack_usage.py --all-contracts build/obj/stack-usage-all
	$(GPRBUILD) -p -c -u -P smb_tests.gpr --subdirs=stack-usage result_caller.adb -cargs:Ada -fcallgraph-info=su -fno-inline
	$(PYTHON) tests/check_stack_usage.py --caller build/test-obj/stack-usage

# With PROOF_CACHE, the whole project is proved into the cache first, so that
# the proof of each mutant (tests/mutant_prove.py) proves only the goals the
# mutant changes; the mutated units that also prove at a much lower steps
# limit are proved there too, and their mutants at that limit
# (tests/mutant_low_steps.py). The undetected mutants are listed, not failed: a person
# judges them.
mutation:
	$(if $(PROOF_CACHE),$(MAKE) prove PROOF_CACHE=$(PROOF_CACHE))
	$(if $(PROOF_CACHE),$(PYTHON) tests/mutant_low_steps.py $(PROOF_CACHE) --all)
	units=$$($(PYTHON) tests/mutation_units.py --all) && \
	ADASMB_MUTATION_UNITS="$$units" ADAMUTANT=$(ADAMUTANT) \
	PROOF_CACHE=$(if $(PROOF_CACHE),$(abspath $(PROOF_CACHE))) sh tests/adamutant_run.sh
	$(PYTHON) tests/mutation_survivors.py

mutation-diff:
	$(if $(PROOF_CACHE),$(MAKE) prove PROOF_CACHE=$(PROOF_CACHE))
	$(if $(PROOF_CACHE),$(PYTHON) tests/mutant_low_steps.py $(PROOF_CACHE) --since $(MUTATION_BASE))
	units=$$($(PYTHON) tests/mutation_units.py --since $(MUTATION_BASE)) && \
	ADASMB_MUTATION_UNITS="$$units" ADAMUTANT=$(ADAMUTANT) \
	PROOF_CACHE=$(if $(PROOF_CACHE),$(abspath $(PROOF_CACHE))) sh tests/adamutant_run.sh --since $(MUTATION_BASE)
	$(PYTHON) tests/mutation_survivors.py

# With PROOF_UNITS, GNATprove's exit status would also count the unproved
# checks an earlier run left for other units, so their results go first.
prove:
	@command -v gnatprove >/dev/null 2>&1 || { echo "gnatprove is required"; exit 127; }
	$(if $(PROOF_UNITS),@rm -f build/proof-obj/gnatprove/*.spark)
	@gnatprove -P proof.gpr --mode=all --level=2 --proof=progressive --report=$(PROOF_REPORT) \
		--steps=$(PROOF_STEPS) --checks-as-errors=on --prover=cvc5,z3,altergo -j4 \
		$(if $(PROOF_CACHE),--memcached-server=file:$(abspath $(PROOF_CACHE))) \
		$(if $(PROOF_UNITS),-u $(PROOF_UNITS)) \
		> gnatprove.out 2>&1; result=$$?; \
		cat gnatprove.out; exit $$result

clean:
	rm -rf build
