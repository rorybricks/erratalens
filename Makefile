VERSION := $(shell awk '/^Version:/ {print $$2}' client/rpm/erratalens-client.spec)
IMAGE := localhost/erratalens:$(VERSION)

.PHONY: all rpm deb container quadlet
all: rpm deb container quadlet

dist:
	mkdir -p dist

deb: | dist
	bash client/deb/build.sh

rpm: | dist
	docker build -f client/rpm/Containerfile --output type=local,dest=dist .

container: | dist
	docker build $(if $(PLATFORM),--platform $(PLATFORM)) -f server/Containerfile -t $(IMAGE) .
	docker save -o dist/erratalens-$(VERSION).tar $(IMAGE)

quadlet: | dist
	sed 's|@IMAGE@|$(IMAGE)|g' deploy/quadlet/erratalens.container.in > dist/erratalens.container
