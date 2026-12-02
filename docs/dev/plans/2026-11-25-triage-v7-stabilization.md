# Стабилизация v7. Контроль Echo и отдельная проверка DeepSeek

**Первое действие агента — использовать готовый контроль Echo.** В последнем проверенном прогоне с исправленной сборкой и рабочим кешем обе роли использовали Qwen 3.8. Итог — `FAILED / NOT_ASSESSED` на Blind через 600,275 с. Этого результата достаточно для сравнения текущего v7 с целевым runner. После этого прогона автор настоящего плана менял только документацию.

**Когда выполнять §§1–3.** Только для отдельного вопроса о том, завершает ли DeepSeek проверку в старом v7. Сначала проверить уже имеющиеся артефакты агента: тот же Echo, снимок, цель, кеш, штатные лимиты и пара Qwen Investigator / DeepSeek Reviewer в `agent-manifest.json`. Если такая попытка уже есть, оформить её по §3, включая технический отказ. Для перехода к целевой архитектуре эта проверка необязательна.

**Сдать один результат:** доходит ли Echo до опубликованной оценки в обычном `agent_auto`, когда Qwen 3.8 расследует, а DeepSeek выполняет Blind и Challenge. При отказе сдать конкретную причину и указать, что успела сделать последняя роль. Одна попытка, штатные 600 секунд и штатные лимиты шагов. Исходники и промпты для этой задачи уже готовы.

## 1. Сверить вход и собрать текущий бинарник

Выполнить блоки из корня репозитория в одной сессии Bash. В локальном контроле Qwen/Qwen с явно указанным кешем итог Echo был `FAILED / NOT_ASSESSED` на Blind через 600,275 с. Вход ниже взят из той попытки. Операторская конфигурация провайдера находится в игнорируемом файле `.env.aihub`. Содержимое файла в отчёт не копировать.

```bash
set -eu
umask 077
control=/tmp/izyan-echo-cache-hAG4uu/out/vex-6edc056d94166e4f466d868b
inputs=internal/productb/triage/testdata/echo-locus-inputs.json
attempt=$(mktemp -d /tmp/izyan-v7-echo-two-models-XXXXXX)
printf 'Каталог попытки: %s\n' "$attempt"
test -r "$control/input.json"
test -r "$inputs"
test -r .env.aihub
export IZYAN_TRIAGE_FIXTURE_GOMODCACHE="$(go env GOMODCACHE)"
repo=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["target"]["repository"])' "$control/input.json")
(cd "$repo" && GOMODCACHE="$IZYAN_TRIAGE_FIXTURE_GOMODCACHE" GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go list -mod=readonly -deps ./middleware) > "$attempt/packages.txt"
grep -Fxq github.com/dgrijalva/jwt-go "$attempt/packages.txt"
go build -o "$attempt/izyan" ./cmd/izyan
git rev-parse HEAD > "$attempt/head.txt"
git status --short > "$attempt/tree.txt"
shasum -a 256 "$attempt/izyan" "$control/input.json" "$inputs" > "$attempt/hashes.txt"
```

При сбое указать команду и первую ошибку. Исправить путь к штатному кешу или восстановить зависимости снимка штатными средствами CI, повторить локальную проверку. До её успеха модельный прогон не расходовать.

## 2. Запустить Echo один раз и дождаться публикации

ID DeepSeek ниже взят из отчёта о прогонах площадки. Если каталог площадки указывает другое действующее имя этой модели, подставить его и записать в отчёт. Команда пишет результат в новый каталог.

```bash
rc=0
"$attempt/izyan" triage \
  --input "$control/input.json" --investigation-inputs "$inputs" \
  --llm-env .env.aihub --decision-mode agent_auto \
  --model Qwen/Qwen3.8-27B --investigator-family qwen \
  --reviewer-model deepseek-ai/DeepSeek-V4.1-Flash-1017 --reviewer-family deepseek \
  --out "$attempt/out" > "$attempt/cli.log" 2>&1 || rc=$?
printf '%s\n' "$rc" > "$attempt/exit-code"
```

## 3. Сдать результат и остановиться

1. Сверить вход, snapshot hash и `materials.json.package_build` с контролем. В `agent-manifest.json` проверить модели и семейства; в доступных стенограммах проверить модель, возвращённую провайдером. Если вызов DeepSeek не состоялся, явно указать это. При отсутствии артефакта использовать exit code и последнюю ошибку из `cli.log`.
2. Из `decision.json` выписать `triage.status` и опубликованную оценку, из `agent-final-resolution.json` — `outcome`, `action`, `authorized` и `reason_codes`. Из `metrics.json` взять `metrics.wall_time_ms`, `llm_steps` и `tool_calls`. Отдельно указать последнюю завершённую роль, роль отказа, количество HTTP 429 по доступным стенограммам и какие существенные инструменты вернули `ERROR` или `PARTIAL`. Отсутствующий тайминг обозначить как неизвестный.
3. При `ANSWERED` сверить решающую посылку с advisory, областью библиотечного API и исходным наблюдением. При `UNRESOLVED` назвать открытый вопрос. При `FAILED` показать точную стадию, ошибку и статус предыдущей стадии. Вердикт из `agent-investigator-assessment.json` подписать как промежуточный.
4. Вернуть пользователю две строки «контроль Qwen/Qwen» и «новый Qwen/DeepSeek», полные пути к новому `decision.json`, `agent-final-resolution.json` и журналу. Если при полном инвентаре и доступной паре моделей v7 снова истратил дедлайн на обязательные роли, зафиксировать ограничение v7 и передать результат в [план замены](2026-11-24-triage-evidence-binding-plan.md). Если Echo получил содержательный итог, следующим отдельным заданием прогнать Caddy, Headscale и Gitleaks на том же бинарнике и конфигурации. Один Echo не устанавливает качество на четырёх кейсах.

Технический отказ измерителя, провайдера или незавершённой проверки остаётся техническим отказом. `EXTERNAL_DEPENDENCY` допустим для конкретного внешнего факта о продукте, который меняет его оценку. Перестановка ролей, изменение таймаута и разработка нового runner находятся за границей этой попытки.
