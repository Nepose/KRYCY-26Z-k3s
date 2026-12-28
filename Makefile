# Skróty do pracy z labem. Pełny opis: README.md
SHELL := /bin/bash
export KUBECONFIG := $(CURDIR)/.kube/config

NS  ?=
POD ?=

.PHONY: help up down kubeconfig phase-a phase-b status falco falco-remove tetragon tetragon-remove central-log central-log-remove experiment triage test test-unit lint rec

help: ## Lista poleceń
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "} {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

up: ## Postaw klaster k3s (VM-ki Lima, faza A)
	infra/up.sh

down: ## Usuń klaster (pyta o potwierdzenie)
	infra/down.sh

kubeconfig: ## Odtwórz .kube/config (np. po sklonowaniu repo przy działającym klastrze)
	infra/kubeconfig.sh

phase-a: ## Faza A: domyślny k3s
	infra/phase.sh a

phase-b: ## Faza B: forensic readiness (audit log, eventy 24 h, retencja logów)
	infra/phase.sh b

status: ## Faza węzłów, węzły i pody
	@infra/phase.sh status
	@kubectl get nodes -o wide
	@kubectl get pods -A

falco: ## Zainstaluj / zaktualizuj Falco z regułami projektu
	detection/falco/install.sh

falco-remove: ## Odinstaluj Falco
	detection/falco/install.sh --uninstall

tetragon: ## Zainstaluj / zaktualizuj Tetragona z politykami projektu (K.8)
	detection/tetragon/install.sh

tetragon-remove: ## Odinstaluj Tetragona (razem z CRD i politykami)
	detection/tetragon/install.sh --uninstall

central-log: ## Wysyłka logów poza węzły: odbiornik na stacji + Fluent Bit (K.4, K.5)
	detection/central-log/install.sh

central-log-remove: ## Usuń Fluent Bit i zatrzymaj odbiornik (zebrane logi zostają)
	detection/central-log/install.sh --uninstall

experiment: ## Pomiar w bieżącej fazie: atak, triage, usunięcie, triage (SC="1 2 3 4" DELAYS="180")
	tools/experiment.sh

triage: ## Zabezpiecz dowody z poda: make triage NS=default POD=nazwa
	@test -n "$(NS)" -a -n "$(POD)" || { echo "Użycie: make triage NS=namespace POD=pod"; exit 2; }
	triage/triage.sh -n "$(NS)" -p "$(POD)"

test: ## Test end-to-end labu (węzły, audit log, Falco)
	tests/smoke.sh

test-unit: ## Testy jednostkowe (bez klastra): timeline.py i triage.sh na zaślepkach
	python3 tests/unit/test_timeline.py
	tests/unit/test_triage.sh

lint: ## shellcheck wszystkich skryptów
	shellcheck -x infra/*.sh infra/node/*.sh infra/libvirt/*.sh detection/*/*.sh scenarios/*.sh scenarios/*/*.sh triage/*.sh tests/*.sh tests/unit/*.sh tools/*.sh

rec: ## Nagraj przebieg celu do docs/logs/ (dowód do raportu): make rec T=test
	@test -n "$(T)" || { echo "Użycie: make rec T=<cel>, np. make rec T=up"; exit 2; }
	@tools/record.sh "$(T)" $(MAKE) --no-print-directory "$(T)" NS="$(NS)" POD="$(POD)"
