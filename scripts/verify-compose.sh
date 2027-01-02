#!/usr/bin/env bash
# Verificação ponta a ponta do deployment em docs/architecture/deployment.md.
# Rode a partir da raiz do repositório (ou via ./scripts/verify-compose.sh).
# O stack permanece em execução ao final. Dados de teste são criados no banco.
set -euo pipefail

cd "$(dirname "$0")/.."

PASS=0
FAIL=0
TMP_DIR="$(mktemp -d)"
BASE=""
TOKEN=""

section() { printf '\n== %s ==\n' "$1"; }
ok() { PASS=$((PASS + 1)); printf '  [OK] %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf '  [FALHA] %s\n' "$1" >&2; }

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

api_curl() {
  curl -fsS -H "Authorization: Bearer $TOKEN" "$@"
}

# ---------------------------------------------------------------------------
section "0. Pré-requisitos"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERRO: docker não encontrado no PATH." >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "ERRO: sem acesso ao daemon Docker." >&2
  echo "Rode: sudo usermod -aG docker \"\$USER\"" >&2
  echo "Depois faça logout/login (ou use um terminal com 'newgrp docker')." >&2
  exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "ERRO: plugin docker compose v2 não encontrado." >&2
  exit 1
fi
ok "docker e docker compose disponíveis"

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERRO: python3 é necessário para validar as respostas JSON." >&2
  exit 1
fi

# ---------------------------------------------------------------------------
section "1. Build e subida do serviço api"

if docker compose up -d --build --wait api; then
  ok "docker compose up -d --build --wait api"
else
  fail "docker compose up -d --build --wait api"
  docker compose logs --tail 80 api || true
  exit 1
fi

MAPPING="$(docker compose port api 8787 | head -n1 | tr -d '\r')"
case "$MAPPING" in
  127.0.0.1:*)
    ok "porta publicada apenas em loopback ($MAPPING)"
    ;;
  *)
    fail "porta deveria estar em 127.0.0.1, veio: ${MAPPING:-vazio}"
    exit 1
    ;;
esac
BASE="http://$MAPPING"

TOKEN="$(docker compose exec -T api cat /config/pico-personal/api.token | tr -d '\r\n')"
if [ -n "$TOKEN" ]; then
  ok "token bearer lido de /config/pico-personal/api.token"
else
  fail "token bearer vazio ou ausente"
  exit 1
fi

# ---------------------------------------------------------------------------
section "2. Autenticação, shell público e console embutido"

CODE="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/v1/health")"
if [ "$CODE" = "401" ]; then
  ok "endpoint autenticado rejeita requisição sem token (401)"
else
  fail "health sem token deveria retornar 401, retornou $CODE"
fi

if api_curl "$BASE/api/v1/health" -o "$TMP_DIR/health.json"; then
  if python3 - "$TMP_DIR/health.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d["status"] == "ok", d
assert d["database"]["status"] == "ok", d
assert d["database"]["schema_version"] >= 1, d
assert d["capture"]["failed"] == 0, d
PY
  then
    ok "health autenticado: status ok, schema $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["database"]["schema_version"])' "$TMP_DIR/health.json"), falhas de captura = 0"
  else
    fail "health autenticado retornou conteúdo inesperado"
  fi
else
  fail "health autenticado indisponível"
fi

if curl -fsS "$BASE/" -o "$TMP_DIR/index.html"; then
  ok "shell público do console servido sem token"
else
  fail "shell público do console indisponível"
fi
if grep -q '/assets/' "$TMP_DIR/index.html"; then
  ok "console de produção embutido (bundle Vite presente)"
else
  fail "HTML placeholder detectado: o build do frontend não entrou na imagem"
fi
while read -r asset; do
  [ -z "$asset" ] && continue
  CODE="$(curl -s -o /dev/null -w '%{http_code}' "$BASE$asset")"
  if [ "$CODE" = "200" ]; then
    ok "asset estático $asset respondeu 200"
  else
    fail "asset estático $asset retornou $CODE"
  fi
done < <(grep -oE '/assets/[A-Za-z0-9._-]+' "$TMP_DIR/index.html" | sort -u)

# ---------------------------------------------------------------------------
section "3. Container, UID, permissões e isolamento"

ID_OUT="$(docker compose exec -T api id 2>&1 || true)"
case "$ID_OUT" in
  *"uid=10001"*) ok "processo do container roda como UID 10001" ;;
  *) fail "container não está rodando como UID 10001: $ID_OUT" ;;
esac

if docker compose exec -T api pico-personal healthcheck; then
  ok "pico-personal healthcheck retornou sucesso"
else
  fail "pico-personal healthcheck falhou"
fi

KEY_STAT="$(docker compose exec -T api stat -c '%a %u:%g' /config/pico-personal/master.key 2>/dev/null || true)"
if [ "$KEY_STAT" = "600 10001:10001" ]; then
  ok "master.key está com modo 600 e dono 10001:10001"
else
  fail "master.key com permissões inesperadas: ${KEY_STAT:-inexistente}"
fi

TOKEN_STAT="$(docker compose exec -T api stat -c '%a %u:%g' /config/pico-personal/api.token 2>/dev/null || true)"
if [ "$TOKEN_STAT" = "600 10001:10001" ]; then
  ok "api.token está com modo 600 e dono 10001:10001"
else
  fail "api.token com permissões inesperadas: ${TOKEN_STAT:-inexistente}"
fi

if docker compose exec -T api sh -c 'touch /etc/pico-verify-write >/dev/null 2>&1'; then
  fail "rootfs deveria ser somente leitura, mas aceitou escrita em /etc"
else
  ok "rootfs somente leitura bloqueia escrita"
fi

if docker compose exec -T api sh -c 'touch /incoming/pico-verify-write >/dev/null 2>&1'; then
  fail "/incoming deveria ser somente leitura, mas aceitou escrita"
else
  ok "/incoming está montado somente leitura"
fi

CID="$(docker compose ps -q api | head -n1)"
if [ -n "$CID" ]; then
  READONLY="$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$CID")"
  PRIVILEGED="$(docker inspect --format '{{.HostConfig.Privileged}}' "$CID")"
  CAPDROP="$(docker inspect --format '{{join .HostConfig.CapDrop ","}}' "$CID")"
  SECOPT="$(docker inspect --format '{{join .HostConfig.SecurityOpt ","}}' "$CID")"
  [ "$READONLY" = "true" ] && ok "ReadonlyRootfs=true" || fail "ReadonlyRootfs=$READONLY"
  [ "$PRIVILEGED" = "false" ] && ok "Privileged=false" || fail "Privileged=$PRIVILEGED"
  [ "$CAPDROP" = "ALL" ] && ok "CapDrop=ALL" || fail "CapDrop=$CAPDROP"
  case "$SECOPT" in
    *no-new-privileges:true*) ok "no-new-privileges habilitado" ;;
    *) fail "SecurityOpt inesperado: ${SECOPT:-vazio}" ;;
  esac
else
  fail "não foi possível obter o container id do serviço api"
fi

if docker compose logs api 2>/dev/null | grep -Fq "$TOKEN"; then
  fail "token bearer apareceu nos logs da API"
else
  ok "token bearer não aparece nos logs da API"
fi

# ---------------------------------------------------------------------------
section "4. Dados do owner via API (documentos, tarefas, anexos, memórias, auditoria)"

SUFFIX="$(date +%s)"
MARKER="verify${SUFFIX}"

cat >"$TMP_DIR/doc-create.json" <<EOF
{"title":"Verificação de deploy ${SUFFIX}","folder":"Verificacao","content":"# Teste\n\nMarcador ${MARKER} criado pelo verify-compose."}
EOF
if api_curl -X POST -H 'Content-Type: application/json' --data-binary @"$TMP_DIR/doc-create.json" \
  "$BASE/api/v1/documents" -o "$TMP_DIR/doc.json"; then
  DOC_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$TMP_DIR/doc.json")"
  ok "documento criado ($DOC_ID)"
else
  fail "falha ao criar documento"
  exit 1
fi

cat >"$TMP_DIR/doc-update.json" <<EOF
{"title":"Verificação de deploy ${SUFFIX}","folder":"Verificacao","content":"# Teste atualizado\n\nMarcador ${MARKER} alterado pelo verify-compose."}
EOF
if api_curl -X PUT -H 'Content-Type: application/json' --data-binary @"$TMP_DIR/doc-update.json" \
  "$BASE/api/v1/documents/$DOC_ID" -o "$TMP_DIR/doc-updated.json"; then
  ok "documento atualizado"
else
  fail "falha ao atualizar documento"
fi

if api_curl "$BASE/api/v1/documents/$DOC_ID" -o "$TMP_DIR/doc-read.json" && python3 - "$TMP_DIR/doc-read.json" "$MARKER" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "Teste atualizado" in d["content"], d
assert sys.argv[2] in d["content"], d
PY
then
  ok "documento lido de volta com o conteúdo atualizado"
else
  fail "leitura do documento divergente"
fi

cat >"$TMP_DIR/task.json" <<EOF
{"title":"Tarefa de verificação ${SUFFIX}","details":"Criada por verify-compose.sh (${MARKER})"}
EOF
if api_curl -X POST -H 'Content-Type: application/json' --data-binary @"$TMP_DIR/task.json" \
  "$BASE/api/v1/tasks" -o "$TMP_DIR/task-created.json"; then
  TASK_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$TMP_DIR/task-created.json")"
  ok "tarefa criada ($TASK_ID)"
else
  fail "falha ao criar tarefa"
  TASK_ID=""
fi

printf 'conteudo de verificacao %s\n' "$MARKER" >"$TMP_DIR/${MARKER}.txt"
SHA_BEFORE="$(sha256sum "$TMP_DIR/${MARKER}.txt" | awk '{print $1}')"
if api_curl -F "file=@$TMP_DIR/${MARKER}.txt;filename=${MARKER}.txt" \
  -F "document_id=$DOC_ID" -F "classification=normal" \
  "$BASE/api/v1/attachments" -o "$TMP_DIR/att.json"; then
  ATT_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$TMP_DIR/att.json")"
  if api_curl "$BASE/api/v1/attachments/$ATT_ID" -o "$TMP_DIR/att-downloaded.txt"; then
    SHA_AFTER="$(sha256sum "$TMP_DIR/att-downloaded.txt" | awk '{print $1}')"
    if [ "$SHA_BEFORE" = "$SHA_AFTER" ]; then
      ok "anexo enviado, baixado e SHA-256 confere ($ATT_ID)"
    else
      fail "SHA-256 do anexo baixado difere do enviado"
    fi
  else
    fail "falha ao baixar anexo"
  fi
else
  fail "falha ao enviar anexo"
fi

if api_curl --get --data-urlencode "q=$MARKER" "$BASE/api/v1/search" -o "$TMP_DIR/search.json" && python3 - "$TMP_DIR/search.json" "$DOC_ID" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("semantic_enabled") in (True, False), d
assert any(x.get("id") == sys.argv[2] for x in d.get("documents", [])), d
PY
then
  ok "busca encontrou o documento de teste"
else
  fail "busca não encontrou o documento de teste"
fi

cat >"$TMP_DIR/memory.json" <<EOF
{"content":"Memória de verificação ${MARKER}.","classification":"normal"}
EOF
if api_curl -X POST -H 'Content-Type: application/json' --data-binary @"$TMP_DIR/memory.json" \
  "$BASE/api/v1/memories/pending" -o "$TMP_DIR/memory-created.json"; then
  MEM_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$TMP_DIR/memory-created.json")"
  if api_curl "$BASE/api/v1/memories/pending" -o "$TMP_DIR/memory-list.json" && \
     python3 - "$TMP_DIR/memory-list.json" "$MEM_ID" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
items = d if isinstance(d, list) else d.get("items", d.get("memories", []))
assert any(x.get("id") == sys.argv[2] for x in items), d
PY
  then
    ok "memória pendente listada para revisão ($MEM_ID)"
  else
    fail "memória pendente não apareceu na lista"
  fi
  CODE="$(api_curl -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/memories/$MEM_ID/confirm")"
  if [ "$CODE" = "204" ]; then
    ok "memória pendente confirmada (204)"
  else
    fail "confirmação de memória retornou $CODE (esperado 204)"
  fi
else
  fail "falha ao criar memória pendente"
fi

if api_curl "$BASE/api/v1/system" -o "$TMP_DIR/system.json" && python3 - "$TMP_DIR/system.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d["schema_version"] >= 1, d
assert 1 <= d["settings"]["search_limit"] <= 100, d
PY
then
  ok "system retornou schema e preferências de busca"
else
  fail "system retornou conteúdo inesperado"
fi

if api_curl -X POST "$BASE/api/v1/system/check" -o "$TMP_DIR/system-check.json" && python3 - "$TMP_DIR/system-check.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("ok") is True, d
PY
then
  ok "integrity check do SQLite retornou ok"
else
  fail "integrity check do SQLite falhou"
fi

if api_curl "$BASE/api/v1/audit?limit=5" -o "$TMP_DIR/audit.json" && python3 - "$TMP_DIR/audit.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("entries"), d
PY
then
  ok "auditoria registrou decisões"
else
  fail "auditoria vazia ou indisponível"
fi

if api_curl "$BASE/api/v1/history?limit=5" -o "$TMP_DIR/history.json"; then
  ok "histórico de interações respondeu 200"
else
  fail "histórico de interações indisponível"
fi

# ---------------------------------------------------------------------------
section "5. Pesquisa privada e documento sensível"

cat >"$TMP_DIR/sensitive.json" <<EOF
{"title":"Verificação sensível ${SUFFIX}","folder":"Verificacao","content":"Conteúdo sensível ${MARKER}.","classification":"sensitive"}
EOF
if api_curl -X POST -H 'Content-Type: application/json' --data-binary @"$TMP_DIR/sensitive.json" \
  "$BASE/api/v1/documents" -o "$TMP_DIR/sensitive-created.json"; then
  SENS_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$TMP_DIR/sensitive-created.json")"
  ok "documento sensível criado ($SENS_ID)"
  if api_curl --get --data-urlencode "q=$MARKER" "$BASE/api/v1/search" -o "$TMP_DIR/search-after.json" && \
     python3 - "$TMP_DIR/search-after.json" "$SENS_ID" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert all(x.get("id") != sys.argv[2] for x in d.get("documents", [])), d
PY
  then
    ok "busca normal não expõe documento sensível"
  else
    fail "busca normal expôs documento sensível"
  fi
else
  fail "falha ao criar documento sensível"
fi

cat >"$TMP_DIR/private-query.json" <<EOF
{"query":"${MARKER}"}
EOF
if api_curl -X POST -H 'Content-Type: application/json' --data-binary @"$TMP_DIR/private-query.json" \
  "$BASE/api/v1/search/private" -o "$TMP_DIR/private-search.json" && \
   python3 - "$TMP_DIR/private-search.json" "$MARKER" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("items"), d
assert any(sys.argv[2] in item.get("text", "") for item in d["items"]), d
PY
then
  ok "pesquisa privada encontrou trecho sanitizado do documento sensível"
else
  fail "pesquisa privada não retornou o documento sensível"
fi

# ---------------------------------------------------------------------------
section "6. Skills no volume /skills"

SKILL_NAME="deploy-check-${SUFFIX}"
python3 - "$SKILL_NAME" "$TMP_DIR/skill-create.json" <<'PY'
import json, sys
name, out = sys.argv[1], sys.argv[2]
content = "---\nname: %s\ndescription: Verificacao temporaria de deploy\n---\nExecute a verificacao.\n" % name
json.dump({"name": name, "enabled": False, "content": content}, open(out, "w", encoding="utf-8"))
PY
if api_curl -X PUT -H 'Content-Type: application/json' --data-binary @"$TMP_DIR/skill-create.json" \
  "$BASE/api/v1/skills/$SKILL_NAME" -o "$TMP_DIR/skill-saved.json"; then
  SKILL_REV="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["revision"])' "$TMP_DIR/skill-saved.json")"
  if docker compose exec -T api test -f "/skills/$SKILL_NAME/SKILL.md.disabled"; then
    ok "skill criada desativada (SKILL.md.disabled)"
  else
    fail "SKILL.md.disabled não encontrado em /skills/$SKILL_NAME"
  fi
  python3 - "$SKILL_NAME" "$SKILL_REV" "$TMP_DIR/skill-enable.json" <<'PY'
import json, sys
name, rev, out = sys.argv[1], sys.argv[2], sys.argv[3]
content = "---\nname: %s\ndescription: Verificacao temporaria de deploy\n---\nExecute a verificacao.\n" % name
json.dump({"name": name, "enabled": True, "content": content, "revision": rev}, open(out, "w", encoding="utf-8"))
PY
  if api_curl -X PUT -H 'Content-Type: application/json' --data-binary @"$TMP_DIR/skill-enable.json" \
    "$BASE/api/v1/skills/$SKILL_NAME" -o "$TMP_DIR/skill-enabled.json"; then
    if docker compose exec -T api test -f "/skills/$SKILL_NAME/SKILL.md"; then
      ok "skill ativada (SKILL.md presente)"
    else
      fail "SKILL.md não encontrado após ativação"
    fi
  else
    fail "falha ao ativar skill"
  fi
  if api_curl "$BASE/api/v1/skills" -o "$TMP_DIR/skills-list.json" && \
     python3 - "$TMP_DIR/skills-list.json" "$SKILL_NAME" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert any(x.get("name") == sys.argv[2] for x in d), d
PY
  then
    ok "skill listada na API"
  else
    fail "skill não listada na API"
  fi
else
  fail "falha ao criar skill de verificação"
fi
docker compose exec -T api rm -rf "/skills/$SKILL_NAME" >/dev/null 2>&1 || true

# ---------------------------------------------------------------------------
section "7. Backup e restauração no container"

BACKUP_PATH="/data/verify-${MARKER}.zip"
RESTORE_PATH="/data/verify-restore-${MARKER}"

if docker compose exec -T api pico-personal backup create --output "$BACKUP_PATH" >"$TMP_DIR/backup-create.txt" 2>&1; then
  ok "backup create concluiu"
else
  fail "backup create falhou: $(cat "$TMP_DIR/backup-create.txt")"
fi
if docker compose exec -T api pico-personal backup verify --input "$BACKUP_PATH" >"$TMP_DIR/backup-verify.txt" 2>&1; then
  ok "backup verify concluiu"
else
  fail "backup verify falhou: $(cat "$TMP_DIR/backup-verify.txt")"
fi
if docker compose exec -T api pico-personal backup restore --input "$BACKUP_PATH" --directory "$RESTORE_PATH" >"$TMP_DIR/backup-restore.txt" 2>&1; then
  if docker compose exec -T api test -f "$RESTORE_PATH/personal.db"; then
    ok "backup restore produziu personal.db em diretório novo"
  else
    fail "personal.db ausente após restore"
  fi
else
  fail "backup restore falhou: $(cat "$TMP_DIR/backup-restore.txt")"
fi
docker compose exec -T api sh -c "rm -rf '$RESTORE_PATH' '$BACKUP_PATH'" >/dev/null 2>&1 || true

# ---------------------------------------------------------------------------
section "8. Persistência de volumes após recriar o container"

OLD_TOKEN="$TOKEN"
if docker compose up -d --force-recreate --wait api; then
  ok "container api recriado sem remover volumes"
else
  fail "falha ao recriar o container api"
  exit 1
fi

TOKEN="$(docker compose exec -T api cat /config/pico-personal/api.token | tr -d '\r\n')"
if [ "$TOKEN" = "$OLD_TOKEN" ]; then
  ok "api.token persistiu no volume /config"
else
  fail "api.token mudou após recriação do container"
fi

MAPPING="$(docker compose port api 8787 | head -n1 | tr -d '\r')"
BASE="http://$MAPPING"

if api_curl "$BASE/api/v1/health" -o "$TMP_DIR/health-after.json"; then
  ok "API voltou saudável após recriação"
else
  fail "API não respondeu saudável após recriação"
fi

if api_curl "$BASE/api/v1/documents/$DOC_ID" -o "$TMP_DIR/doc-after.json" && \
   python3 - "$TMP_DIR/doc-after.json" "$MARKER" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert sys.argv[2] in d["content"], d
PY
then
  ok "documento persistiu no volume /data"
else
  fail "documento não persistiu após recriação do container"
fi

if docker compose exec -T api test -f /config/pico-personal/master.key; then
  ok "master.key persistiu no volume /config"
else
  fail "master.key ausente após recriação"
fi

# ---------------------------------------------------------------------------
section "Resumo"
printf 'Verificações OK: %d\n' "$PASS"
printf 'Falhas: %d\n' "$FAIL"
printf 'Stack permanece em execução em %s\n' "$BASE"
printf 'Leia o token com: docker compose exec -T api cat /config/pico-personal/api.token\n'
printf 'Dados de teste criados com marcador: %s\n' "$MARKER"

if [ "$FAIL" -ne 0 ]; then
  printf '\nVERIFY_COMPOSE_FAILED\n' >&2
  exit 1
fi
printf '\nVERIFY_COMPOSE_OK\n'
