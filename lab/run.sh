#!/usr/bin/env bash
# 最小检测靶场：构建隔离容器 → 跑行为脚本 → 采集 → 跑平台 overview → 清理。
#
# 安全边界：容器在 internal 网络内、无 privileged、无 host network、
# 不挂载宿主机目录（仅 behaviors 只读）；运行结束自动 down -v。
set -euo pipefail

LAB_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$LAB_DIR/.." && pwd)"
COMPOSE=(docker compose -f "$LAB_DIR/docker-compose.yml")
TS="$(date +%Y%m%d-%H%M%S)"
RUN_DIR="$LAB_DIR/runs/$TS"
mkdir -p "$RUN_DIR"

cleanup() {
  "${COMPOSE[@]}" down -v >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> 构建并启动靶场容器（首次需拉取镜像/安装依赖）"
"${COMPOSE[@]}" up -d --build

echo "==> 等待目标容器就绪"
ready=0
for _ in $(seq 1 30); do
  if "${COMPOSE[@]}" exec -T target curl -fsS -o /dev/null http://127.0.0.1/ 2>/dev/null; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  echo "目标容器未在 30 秒内就绪，导出日志后退出" >&2
  "${COMPOSE[@]}" logs target >"$RUN_DIR/target.log" 2>&1 || true
  exit 1
fi

echo "==> 依次执行 behaviors/*.sh（在容器内，工作目录 /）"
shopt -s nullglob
for script in "$LAB_DIR"/behaviors/*.sh; do
  name="$(basename "$script")"
  echo "  - $name"
  if ! "${COMPOSE[@]}" exec -T -w / target sh "/lab/behaviors/$name"; then
    echo "    行为失败：$name（继续）" >&2
  fi
done
shopt -u nullglob
sleep 1

echo "==> 采集容器内监听端口与 Nginx 访问日志"
"${COMPOSE[@]}" exec -T target ss -H -lntu >"$RUN_DIR/ss.txt" || true
"${COMPOSE[@]}" exec -T target cat /var/log/nginx/access.log >"$RUN_DIR/access.log" 2>/dev/null || true
"${COMPOSE[@]}" logs target >"$RUN_DIR/target.log" 2>&1 || true

echo "==> 转换采集数据为平台契约 JSONL"
python3 "$LAB_DIR/collect.py" \
  --ss-file "$RUN_DIR/ss.txt" \
  --access-log "$RUN_DIR/access.log" \
  --out-dir "$RUN_DIR" \
  --hostname lab-target \
  --os "debian-bookworm (lab)" \
  --arch "$(uname -m)"

echo "==> 运行平台离线检测（overview）"
cd "$ROOT_DIR"
set +e
python3 -m engine.main overview \
  --host "$RUN_DIR/host.jsonl" \
  --web "$RUN_DIR/web.jsonl" \
  --out-html "$RUN_DIR/report.html" \
  --out-md "$RUN_DIR/report.md"
overview_code=$?
set -e
# overview：0=无发现，1=有候选发现（正常），>=2=输入或运行错误。
if [ "$overview_code" -ge 2 ]; then
  echo "检测失败（overview 退出码 $overview_code）" >&2
  exit "$overview_code"
fi

echo "==> 完成：$RUN_DIR"
echo "    报告：$RUN_DIR/report.html"
