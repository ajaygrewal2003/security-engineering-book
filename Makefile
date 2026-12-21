.PHONY: test-labs lab-image lab-shell test-labs-docker

IMAGE ?= secbook-lab
DOCKER_ARGS ?=
DOCKER_RUN = docker run --rm --platform linux/amd64 \
	-v "$(CURDIR)":/book \
	--cap-add SYS_PTRACE --security-opt seccomp=unconfined \
	--add-host host.docker.internal:host-gateway $(DOCKER_ARGS)

# Run labs directly on this machine (Linux). M=07 limits to one module.
test-labs:
	./scripts/test-labs.sh $(M)

# Build the x86-64 lab image (needed once, and after Dockerfile.lab changes).
lab-image:
	docker build --platform linux/amd64 -f Dockerfile.lab -t $(IMAGE) .

# Interactive Linux shell with the repo mounted at /book. Edit on your host, run here.
lab-shell:
	$(DOCKER_RUN) -it $(IMAGE) bash

# Run every lab inside the container as the non-root 'student' user, on a scratch copy
# of the repo (so venvs/binaries built for Linux never land in your host checkout).
test-labs-docker:
	$(DOCKER_RUN) $(IMAGE) bash -c 'sudo rsync -a --exclude .git --exclude .venv --exclude node_modules /book/ /tmp/book/ && sudo chown -R student:student /tmp/book && cd /tmp/book && ./scripts/test-labs.sh $(M)'
