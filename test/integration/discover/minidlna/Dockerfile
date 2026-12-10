FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends minidlna \
    && rm -rf /var/lib/apt/lists/*
# One tiny valid WAV (0.1 s of silence, 8 kHz mono 8-bit) so the media dir is not empty.
RUN mkdir -p /media/Music /var/cache/minidlna && \
    { printf 'RIFF\x24\x03\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x40\x1f\x00\x00\x40\x1f\x00\x00\x01\x00\x08\x00data\x00\x03\x00\x00'; \
      head -c 768 /dev/zero | tr '\0' '\200'; } > /media/Music/silence.wav
COPY minidlna.conf /etc/minidlna.conf
ENTRYPOINT ["minidlnad", "-d", "-S", "-f", "/etc/minidlna.conf", "-P", "/tmp/minidlna.pid"]
