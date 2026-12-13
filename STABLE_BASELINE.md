# Stable Baseline / Стабильная конфигурация

**Recorded / Зафиксировано:** 2026-12-13

This document records the last configuration that was restored and verified in live use. It is an operational baseline, not a claim that experimental work has been merged.

Этот документ фиксирует последнюю конфигурацию, восстановленную и проверенную в работе. Это эксплуатационная стабильная база; экспериментальные изменения в неё не входят.

## Verified combination / Проверенная связка

- **JPN Android:** published release **1.3.5**.
- **TURN server:** `vk-turn-proxy` release **`jpn-turn-server-v1.1.1`**.
- **Server source commit:** `4e20aa26c8bae051bda0d67f52b0a19138e11ee6`.
- **Server binary:** `vk-turn-server-linux-amd64`.
- **Server binary SHA-256:** `a0ce19263f044e2e73985b1918839f2aae166559c5d23888b824a67123eec4af`.

The Android client used is the client included in the published JPN 1.3.5 release. The experimental Session ID client build is not part of this baseline.

Используется клиент, включённый в опубликованный релиз JPN 1.3.5. Экспериментальная сборка клиента с Session ID в эту стабильную конфигурацию не входит.

## Verification / Результат проверки

After restoring the v1.1.1 server binary on the VPS:

- DTLS connections were established successfully.
- Heartbeat Ping/Pong exchange was observed.
- JPN displayed **20/20 active streams**.
- The TURN connection was operational again.

После восстановления серверного бинарника v1.1.1 на VPS:

- DTLS-соединения успешно устанавливаются.
- Обмен heartbeat Ping/Pong проходит.
- JPN показывает **20/20 активных потоков**.
- Работа TURN восстановлена.

## Compatibility and rollback boundary / Совместимость и границы отката

- Keep server release `jpn-turn-server-v1.1.1` as the known-good server baseline.
- Do not deploy the Session ID server/client implementation as part of this baseline.
- The experimental branch `heartbeat-session-id` and draft PR #2 remain separate and untouched.
- Any future Session ID rollout must be tested as a separate change, with server/client compatibility verified before deployment.

- Считать релиз сервера `jpn-turn-server-v1.1.1` проверенной стабильной базой.
- Не включать серверную и клиентскую реализацию Session ID в эту конфигурацию.
- Экспериментальная ветка `heartbeat-session-id` и черновой PR №2 остаются отдельно и не изменяются.
- Любое будущее внедрение Session ID проверять отдельно, предварительно проверив совместимость клиента и сервера.

## Scope / Область фиксации

This record confirms the observed working combination on 2026-12-13. It does not identify a new JPN source commit or create a new application/server release.

Эта запись подтверждает работоспособность указанной связки на 13.12.2026. Она не фиксирует новый коммит исходного кода JPN и не создаёт новый релиз приложения или сервера.
