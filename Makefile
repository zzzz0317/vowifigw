.PHONY: all web backend test clean docker-build install-systemd

BINARY := bin/vowifigw

all: web backend

web:
	cd web && npm run build

backend:
	CGO_ENABLED=1 go build -buildvcs=false -trimpath -ldflags="-s -w" -o $(BINARY) ./cmd/vowifigw

test:
	go test -v -race ./internal/...

docker-build:
	docker compose -f deploy/docker/docker-compose.yml build

install-systemd: all
	install -d -m 0750 /etc/vowifigw /var/lib/vowifigw
	id -u vowifigw >/dev/null 2>&1 || useradd --system --home-dir /var/lib/vowifigw --shell /usr/sbin/nologin -G plugdev vowifigw
	install -m 0755 $(BINARY) /usr/local/bin/vowifigw
	[ -f /etc/vowifigw/config.yaml ] || install -m 0640 -o vowifigw -g plugdev configs/config.example.yaml /etc/vowifigw/config.yaml
	chown -R vowifigw:plugdev /var/lib/vowifigw /etc/vowifigw
	install -m 0644 deploy/udev/99-vowifigw-ccid.rules /etc/udev/rules.d/99-vowifigw-ccid.rules
	udevadm control --reload-rules && udevadm trigger
	install -m 0644 deploy/systemd/vowifigw.service /etc/systemd/system/vowifigw.service
	systemctl daemon-reload
	systemctl enable --now vowifigw.service

clean:
	rm -rf bin/ internal/webui/dist/*
	mkdir -p internal/webui/dist && echo "<!doctype html><html></html>" > internal/webui/dist/index.html
