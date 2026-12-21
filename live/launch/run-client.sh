#!/usr/bin/env bash
# usage: run-client.sh <username> <uuid> <gameDir> <width> <height> [logfile]
set -u
BASE="[REDACTED_PATH]/wc_live"
JAVA="[REDACTED_PATH]/java.exe"
NAME="$1"; UUID="$2"; GDIR="$3"; W="$4"; H="$5"; LOG="${6:-$GDIR/client.out.log}"
CP="$(cat "$BASE/client_cp.txt")"
EXTRACT="$GDIR/.native-extract"
mkdir -p "$EXTRACT"
cd "$GDIR"
"$JAVA" -Xms256m -Xmx1536m \
  -XX:+UnlockDiagnosticVMOptions -XX:-UseBASE64Intrinsics \
  -Djava.awt.headless=false \
  -Dlog4j.configurationFile="file:///$BASE/launch/log4j.xml" \
  -Dlog4j2.formatMsgNoLookups=true \
  -Djna.tmpdir="$EXTRACT" \
  -Dorg.lwjgl.system.SharedLibraryExtractPath="$EXTRACT" \
  -Dio.netty.native.workdir="$EXTRACT" \
  -Dminecraft.launcher.brand=wc-live -Dminecraft.launcher.version=1 \
  -cp "$CP" \
  -DFabricMcEmu=" net.minecraft.client.main.Main " \
  net.fabricmc.loader.impl.launch.knot.KnotClient \
  --username "$NAME" --version 1.21.11 --gameDir "$GDIR" \
  --assetsDir "[REDACTED_PATH]/assets" --assetIndex 1.21.11-29 \
  --uuid "$UUID" --accessToken 0 --clientId 0 --xuid 0 --versionType release \
  --width "$W" --height "$H" \
  --quickPlayMultiplayer 127.0.0.1:25565 > "$LOG" 2>&1
echo "EXIT=$?" >> "$LOG"
