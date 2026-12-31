# =====================================================================
# Makefile Intrusion Sentinel
#
#   make build                                 # dotnet build of the solution (Release)
#   make test                                  # unit tests
#   make run                                   # local server, simulated mode, on http://localhost:5290 (needs INTRUSION_MCP_API_KEY)
#   make docker-build TAG=1.0.0                # local image of the simulated demo
#   make package      VERSION=1.0.0            # tarball for a real host (RID=linux-x64|linux-arm64): single binary + systemd unit + install script
#   make up                                    # = lab-up
#   make down                                  # = lab-down
#   make lab-build                             # builds the lab images (lab-01, attacker, tunnel) without starting them
#   make lab-up                                # Docker lab: Ubuntu server with the package installed + attack console on http://localhost:8090
#   make lab-down                              # stops the lab (keeps the tunnel login: same public address)
#   make lab-restart                           # lab-down + lab-up, rebuilding the images
#   make lab-rebuild                           # rebuilds the images from scratch (no cache) and restarts the lab
#   make lab-up-msf                            # (re)starts the Metasploit container alone (it also starts with lab-up)
#   make lab-down-msf                          # stops the Metasploit container, leaves the rest of the lab running
#   make lab-ps                                # state and health of the lab's containers
#   make lab-logs     [SVC=tunnel]             # follows the logs (all containers, or one: server|attacker|tunnel|metasploit)
#   make lab-shell    [SVC=server]             # shell in a lab container
#   make lab-isolation-check                   # checks that lab-01 and Metasploit cannot reach the internet
#   make lab-check-bans                        # checks on lab-01 that only a person lifts a person's ban
#   make lab-check-trials                      # the tests and the scenarios of the trials (specification 010), against lab-01
#   make lab-open                              # opens the console in the browser
#   make lab-reset                             # stops the lab and deletes all its state, tunnel login included
#   make key                                   # prints the SHA-256 of a key read from the terminal (never the key)
#
# INTRUSION_MCP_API_KEY is read from the environment, never written in a file of the repo.
# =====================================================================

.DEFAULT_GOAL := help

TAG     ?= dev
VERSION ?= 0.19.0
IMAGE   := intrusion-sentinel-demo:$(TAG)
SERVER  := src/IntrusionSentinel.Server/IntrusionSentinel.Server.csproj
RID     ?= linux-x64
SVC     ?= server
# lab/.env (see lab/.env.example): with PUBLIC_DOMAIN set, the lab publishes its API and page for that domain instead
# of opening a Dev Tunnel.
-include lab/.env
LAB     := docker compose -f lab/docker-compose.yml $(if $(strip $(PUBLIC_DOMAIN)),-f lab/docker-compose.domain.yml) --env-file lab/.env

.PHONY: help build test run docker-build package key up down \
        lab-build lab-up lab-down lab-restart lab-rebuild lab-ps lab-logs lab-shell lab-check-bans lab-open lab-reset \
        lab-up-msf lab-down-msf lab-env lab-isolation-check lab-check-trials

help:
	@grep -E '^#   make' Makefile | sed 's/^#   //'

build:
	dotnet build IntrusionSentinel.slnx -c Release

test:
	dotnet test IntrusionSentinel.slnx -c Release --verbosity minimal

run:
	@test -n "$$INTRUSION_MCP_API_KEY" || (echo "INTRUSION_MCP_API_KEY is not set" && exit 1)
	Server__Mode=simulated Urls=http://localhost:5290 \
	ApiKeys__Hash=$$(printf '%s' "$$INTRUSION_MCP_API_KEY" | shasum -a 256 | cut -d' ' -f1) \
	dotnet run -c Release --project $(SERVER)

docker-build:
	docker build --platform linux/amd64 -t $(IMAGE) .

package:
	deploy/package.sh $(VERSION) $(RID) out

# Reads the key from the terminal so it never lands in the shell history: `make key`
key:
	@read -s -p "key: " K; echo; printf '%s' "$$K" | shasum -a 256 | cut -d' ' -f1

# The lab key lives in lab/.env (git-ignored), created on the first run; the console sends it, the server keeps its hash.
lab/.env:
	@sed -e "s/^LAB_API_KEY=.*/LAB_API_KEY=lab-key-$$(openssl rand -hex 24)/" -e "s/^PROD_API_KEY=.*/PROD_API_KEY=$$(openssl rand -hex 32)/" \
	  -e "s/^LAB_PROPOSE_KEY=.*/LAB_PROPOSE_KEY=lab-propose-$$(openssl rand -hex 24)/" \
	  -e "s/^DASHBOARD_PASSWORD=.*/DASHBOARD_PASSWORD=$$(openssl rand -hex 10)/" \
	  -e "s/^MSF_RPC_PASSWORD=.*/MSF_RPC_PASSWORD=$$(openssl rand -hex 16)/" lab/.env.example > $@
	@echo "created lab/.env with new keys (PUBLIC_DOMAIN empty: Dev Tunnel, test key shown on the page)"

# A lab/.env made before the propose key or the page's login existed gets them, once; everything else in it is kept.
lab-env: lab/.env
	@grep -q '^LAB_PROPOSE_KEY=.' lab/.env || { grep -v '^LAB_PROPOSE_KEY=' lab/.env > lab/.env.tmp; \
	  printf 'LAB_PROPOSE_KEY=lab-propose-%s\n' "$$(openssl rand -hex 24)" >> lab/.env.tmp; \
	  mv -f lab/.env.tmp lab/.env; echo "added LAB_PROPOSE_KEY to lab/.env"; }
	@grep -q '^DASHBOARD_USER=' lab/.env || printf '\nDASHBOARD_USER=admin\n' >> lab/.env
	@grep -q '^DASHBOARD_PASSWORD=.' lab/.env || { sed -i.bak '/^DASHBOARD_PASSWORD=$$/d' lab/.env && rm -f lab/.env.bak \
	  && printf 'DASHBOARD_PASSWORD=%s\n' "$$(openssl rand -hex 10)" >> lab/.env; echo "added DASHBOARD_PASSWORD to lab/.env"; }
	@grep -q '^MSF_RPC_PASSWORD=.' lab/.env || { sed -i.bak '/^MSF_RPC_PASSWORD=$$/d' lab/.env && rm -f lab/.env.bak \
	  && printf 'MSF_RPC_PASSWORD=%s\n' "$$(openssl rand -hex 16)" >> lab/.env; echo "added MSF_RPC_PASSWORD to lab/.env"; }

up: lab-up
down: lab-down

lab-build: lab-env
	$(LAB) build

lab-up: lab-env
	$(LAB) up -d --build
	@echo "console (attacchi): http://localhost:8090 · pagina del server: http://localhost:8089 (mappa pubblica)"
	@echo "schede «Da sistemare» e «Stato server»: utente $$(sed -n 's/^DASHBOARD_USER=//p' lab/.env)  password $$(sed -n 's/^DASHBOARD_PASSWORD=//p' lab/.env)  (lab/.env)"

# Keeps the Dev Tunnels login and the tunnel id (volume tunnel-login): the public address stays the same.
lab-down: lab/.env
	$(LAB) down

# The Metasploit container (official image, ~2 GB) starts with lab-up; this (re)starts it alone, e.g. after
# lab-down-msf. First run pulls the image and msfrpcd takes ~30 s to answer; the console's "Metasploit · …" scenarios
# light up when it does.
lab-up-msf: lab/.env
	$(LAB) up -d metasploit
	@echo "Metasploit container up (msfrpcd); console: http://localhost:8090"

lab-down-msf: lab/.env
	$(LAB) stop metasploit && $(LAB) rm -f metasploit

lab-restart: lab-down lab-up

lab-rebuild: lab-env
	$(LAB) build --no-cache
	$(LAB) up -d --force-recreate
	@echo "console: http://localhost:8090"

lab-ps: lab/.env
	$(LAB) ps

lab-logs: lab/.env
	$(LAB) logs -f --tail=200 $(if $(filter command line,$(origin SVC)),$(SVC))

lab-shell: lab/.env
	$(LAB) exec $(SVC) bash

# Checks that lab-01 and Metasploit have no way out to the internet (compose file, then the running containers).
lab-isolation-check:
	lab/isolation-check.sh

# Checks on lab-01 that a person's ban is lifted only by a person: launches three attacks, about a minute.
lab-check-bans:
	tests/smoke/lab-bans.sh

# The trials of specification 010, in a container of the attacker's image: first the tests (limits, mark, stop, check
# sets), then every scenario and both tools against lab-01. It starts lab-01 when it is not running, and needs no port.
lab-check-trials: lab/.env
	$(LAB) run --rm -T --entrypoint python3 attacker -m unittest discover -s /lab/tests
	$(LAB) run --rm -T --entrypoint python3 attacker /lab/trial.py

lab-open:
	open http://localhost:8090

# Deletes everything, the tunnel login too: the next tunnel gets a new address.
lab-reset: lab/.env
	$(LAB) down -v
