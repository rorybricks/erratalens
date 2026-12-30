VERSION := $(shell awk '/^Version:/ {print $$2}' client/rpm/erratalens-client.spec)
IMAGE := localhost/erratalens:$(VERSION)

.PHONY: all rpm container quadlet
all: rpm container quadlet

dist:
	mkdir -p dist

rpm: | dist
	docker build -f client/rpm/Containerfile --output type=local,dest=dist .

container: | dist
	docker build -f server/Containerfile -t $(IMAGE) .
	docker save -o dist/erratalens-$(VERSION).tar $(IMAGE)

quadlet: | dist
	sed 's|@IMAGE@|$(IMAGE)|g' deploy/quadlet/erratalens.container.in > dist/erratalens.container
