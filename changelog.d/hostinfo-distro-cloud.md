* **control:** Detect Linux cloud providers from DMI sysfs (`aws`, `gcp`, `digitalocean`, `hetzner`) in `HostInfoData::cloud` and forward `Distro`, `DistroVersion`, `DistroCodeName`, `Container`, `Env` and `Cloud` in registration and logout `HostInfo` as well as map requests.
  Also port Go's `PRETTY_NAME` and `/etc/centos-release` fallbacks when `/etc/os-release` omits `VERSION_ID`.
