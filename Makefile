# open-wire — one-command deploy / attack / teardown.
# Real homelab values come from the gitignored unraid.env (never committed).
# Everything is labelled com.jlu.lab=open-wire so `make down` removes all of it.
LAB := open-wire
SHELL := /bin/bash

# Pulls $(UNRAID_SSH) / $(APPDATA) / $(OLLAMA_URL) from the gitignored env file.
include unraid.env
export
REMOTE := $(APPDATA)/labs/$(LAB)

.PHONY: up attack evidence down verify ps logs

## Copy the lab up and bring it online (namespaced + labelled).
up:
	ssh "$(UNRAID_SSH)" "mkdir -p $(REMOTE)"
	scp -r ./* "$(UNRAID_SSH):$(REMOTE)/"
	ssh "$(UNRAID_SSH)" "cd $(REMOTE) && OLLAMA_URL='$(OLLAMA_URL)' docker compose up -d --build"
	ssh "$(UNRAID_SSH)" "docker ps --filter label=com.jlu.lab=$(LAB)"

## Play every attack end to end and write evidence on the box.
attack:
	ssh "$(UNRAID_SSH)" "docker exec lab-$(LAB)-runner python run.py"

## Pull the captured evidence back into this repo.
evidence:
	scp -r "$(UNRAID_SSH):$(REMOTE)/evidence/." ./evidence/

## Tear everything down and verify nothing is left behind.
down:
	ssh "$(UNRAID_SSH)" "\
	  cd $(REMOTE) 2>/dev/null && docker compose down -v --remove-orphans --rmi local; \
	  docker ps -aq        --filter label=com.jlu.lab=$(LAB) | xargs -r docker rm -f; \
	  docker network ls -q --filter label=com.jlu.lab=$(LAB) | xargs -r docker network rm; \
	  docker volume ls -q  --filter label=com.jlu.lab=$(LAB) | xargs -r docker volume rm; \
	  rm -rf $(REMOTE)"
	$(MAKE) verify

## Confirm the box is clean.
verify:
	ssh "$(UNRAID_SSH)" "\
	  echo '== containers =='; docker ps -a --filter label=com.jlu.lab=$(LAB); \
	  echo '== networks ==';   docker network ls --filter label=com.jlu.lab=$(LAB); \
	  echo '== volumes ==';    docker volume ls --filter label=com.jlu.lab=$(LAB); \
	  echo '== images ==';     docker images --filter label=com.jlu.lab=$(LAB); \
	  echo '== dir ==';        ls -d $(REMOTE) 2>/dev/null || echo gone; \
	  echo '== lab ports =='; ss -ltn | grep -E ':91[0-9][0-9]' || echo 'no lab ports listening'"

ps:
	ssh "$(UNRAID_SSH)" "docker ps --filter label=com.jlu.lab=$(LAB)"

logs:
	ssh "$(UNRAID_SSH)" "cd $(REMOTE) && docker compose logs --tail=80"
