# NFSv4 Integration Tests

This directory contains integration tests for the Go NFSv4 client against NFS-Ganesha.

## Running the tests

```bash
make integration
```

This target builds the Docker image, starts the NFS-Ganesha container, runs the integration tests with environment variables set, and cleans up the container afterward.

Alternatively, to manage the server manually:

```bash
# Start the server
make integration-up

# Run tests
NFS_TEST_ADDR=127.0.0.1:20490 NFS_TEST_EXPORT=/export go test -tags integration -count=1 ./nfs/...

# Stop the server
make integration-down
```

## Test server details

The Docker container exports an NFS share at `127.0.0.1:20490` listening on TCP.

Supported NFS versions:
- NFSv4.0
- NFSv4.1
- NFSv4.2

Configuration: Ganesha is configured with PrivilegedPort=false to allow unprivileged client connections (source port ≥ 1024).

## Export tree layout

The test server exports `/export` as read-only with the following structure:

```
/export
├── hello.txt           # Content: "hello, world\n"
├── dir/
│   ├── a.txt          # Content: "a\n"
│   ├── b.txt          # Content: "b\n"
│   └── sub/
│       └── deep.txt   # Content: "deep\n"
├── empty/             # Empty directory
├── big.bin            # 5 MiB file of repeating 'A' bytes (5242880 bytes)
├── big.bin.sha256     # SHA256 hash of big.bin (hex digest on a single line)
├── link               # Relative symlink: link -> hello.txt
├── escape             # Absolute symlink: escape -> ../../etc/passwd
├── many/              # Directory with 1500 small files
│   ├── f0000
│   ├── f0001
│   ├── ...
│   └── f1499
└── ünïcödé.txt        # File with UTF-8 name, content: "unicode\n"
```

## Test scenarios

The exported tree exercises key NFS operations:

- **Regular files**: small and large file access (hello.txt, big.bin)
- **Directories**: directory enumeration, nested directories (dir/sub/)
- **Empty directories**: handling of empty dir/ structures
- **Symlinks**: relative symlinks (link), absolute symlinks that escape the export (escape)
- **Many files**: READDIR pagination with 1500 files in many/
- **Unicode**: UTF-8 file names (ünïcödé.txt)
- **Hashes**: integrity verification using big.bin.sha256

## Implementation notes

- Grace period is set to 5 seconds for faster test cycles.
- Lease lifetime is 10 seconds.
- Root squashing is disabled (No_Root_Squash) for simpler testing.
- Only the sys security flavor is enabled.
- Dbus is started in the container to satisfy potential ganesha dependencies.
- The entrypoint creates the entire test tree with deterministic content and starts ganesha.nfsd in foreground mode with logging to stdout.

## Verification without the Go client

To verify the server works manually:

```bash
# Start the server
make integration-up

# From another terminal, check the container logs
docker logs fs-ganesha

# If your Docker host supports privileged mounts, test with nfs-common:
docker run --rm --privileged --net container:fs-ganesha debian:bookworm-slim bash -c '
  apt-get update && apt-get install -y nfs-common
  mkdir -p /mnt
  for version in 4.0 4.1 4.2; do
    echo "Testing NFSv4.$version..."
    mount -t nfs4 -o vers=4.$((${version:0:1})),port=2049 127.0.0.1:/export /mnt
    if [ $? -eq 0 ]; then
      echo "Mount succeeded"
      ls /mnt
      cat /mnt/hello.txt
      umount /mnt
    else
      echo "Mount failed for 4.$version"
    fi
  done
'
```

If privileged mounts are not available, the server logs confirm the export is active:

```bash
docker logs fs-ganesha | grep -i "export\|nfs\|protocol"
```
