# 画面の無い所で動かす本物の OBS (30.0.2)。描画は Mesa のソフトウェア実装。
FROM ubuntu:24.04
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    obs-studio obs-plugins xvfb xauth ffmpeg libgl1-mesa-dri dbus-x11 pulseaudio >/dev/null \
 && rm -rf /var/lib/apt/lists/*
RUN ffmpeg -loglevel error -f lavfi -i testsrc2=size=1280x720:rate=30 \
    -f lavfi -i sine=frequency=440:sample_rate=48000 -t 10 \
    -c:v libx264 -preset ultrafast -pix_fmt yuv420p -c:a aac -shortest /clip.mp4
COPY obs /root/.config/obs-studio
ENV XDG_RUNTIME_DIR=/tmp LIBGL_ALWAYS_SOFTWARE=1 APUS_BROADCAST_AUTOSTART=1
CMD ["xvfb-run", "-a", "-s", "-screen 0 1280x720x24", "obs", "--multi", "--disable-updater", "--disable-shutdown-check", "--collection", "e2e", "--profile", "e2e"]
