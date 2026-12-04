# Спецификация Aksai v0.1 (`Bones`)

Этот документ фиксирует базовые контракты, реализованные в прототипе v0.1: иерархию ключей, транспортный ABI для WASM-модулей, протокол рукопожатия и правила `Docking Safety`.

---

## 1. Идентичность и отзыв устройств (`CodeRed`)

В системе нет глобальных аккаунтов и центрального сервера регистрации.

- **`MasterIdentity`** — корневая пара ключей `Ed25519`. `node_id = BLAKE3(master_pubkey)`.
- **`DeviceIdentity`** — ключ конкретного устройства/паттерна (`Hostbody`), снабжённый сертификатом `DeviceCertificate`:
  - `master_pubkey: [u8; 32]`
  - `device_pubkey: [u8; 32]`
  - `role: Primary | Standard | Passive`
  - `epoch: u64`
  - `signature` (подпись `MasterIdentity` с доменом `aksai-cert-v1`)
- **`CodeRedRevocation`** — широковещательный сигнал отзыва скомпрометированного или потерянного устройства:
  - `target_device_id: [u8; 32]`
  - `min_valid_epoch: u64`
  - `reason: String`
  - `issuer_pubkey: [u8; 32]`
  - `signature` (подпись `MasterIdentity` с доменом `aksai-codered-v1`)

**Защита от бунта скомпрометированного узла:** подчинённый ключ устройства (`DeviceIdentity`) не может выпустить `CodeRedRevocation` — `verify()` проверяет, что подпись сделана именно `MasterIdentity`. Если устройство скомпрометировано, оно не может отозвать мастер-узел или соседние устройства.

---

## 2. Криптография сессии

1. Инициатор и ответчик обмениваются эфемерными ключами `X25519` (`HandshakeInit` / `HandshakeAck`) и 16-байтными случайными nonce.
2. Вычисляется `transcript_hash = BLAKE3(init_eph || init_nonce || ack_eph || ack_nonce)`.
3. Из общего секрета ECDH и `transcript_hash` через `blake3::derive_key` выводятся **раздельные ключи** для направлений `tx` и `rx` (`aksai-tx-v1` / `aksai-rx-v1`).
4. Шифрование полезной нагрузки — `ChaCha20-Poly1305` с монотонным 64-битным счётчиком nonce. Повторная доставка (replay) старых пакетов отклоняется.
5. Для профиля `pipe` в доверенных локальных сетях допускается режим `CipherSuite::Plaintext`.

---

## 3. Протокол `Docking Safety`

Скрытность от DPI обеспечивается тем, что открытый «паспорт» не передаётся до установления канала:

1. Устанавливается физическое/транспортное соединение через активный `.wasm`-модуль.
2. Выполняется эфемерный обмен `X25519` и включается `SessionCipher`.
3. **Уже внутри шифрованного канала** стороны обмениваются подписанными `CapabilityPassport`:
   - `cert: DeviceCertificate`
   - `e2ee_suite: CipherSuite`
   - `transport_name: String`
   - `transport_wasm_hash: [u8; 32]`
   - `storage_mode: RamOnly | EncryptedDisk | PlainDisk`
   - `is_relay: bool`
   - `signature`
4. `evaluate_docking()` проверяет подписи, `RevocationList`, соответствие локальной политике (`Stealth` / `Field` / `Pipe`) и возвращает `DockingReport` с вердиктом `Allow`, `Warn` или `Reject`.

---

## 4. ABI WASM-транспортов (`aksai_transport_v1`)

Любой `.wasm`-модуль для таргета `wasm32-unknown-unknown` должен экспортировать:

- `memory` — линейная память.
- `aksai_alloc(len: i32) -> i32` — выделение буфера в памяти плагина.
- `aksai_dealloc(ptr: i32, len: i32)` — освобождение буфера.
- `aksai_encode(in_ptr: i32, in_len: i32, out_ptr_ptr: i32, out_len_ptr: i32) -> i32` — упаковка кадра в проводной формат (`0` — успех, `< 0` — ошибка).
- `aksai_decode(in_ptr: i32, in_len: i32, out_ptr_ptr: i32, out_len_ptr: i32, consumed_ptr: i32) -> i32`:
  - `1` — декодирован полный кадр, записаны `out_ptr`, `out_len` и количество потреблённых входных байт `consumed`.
  - `0` — недостаточно данных (фрагментированный TCP-поток), нужно дочитать.
  - `< 0` — ошибка формата.

### Ограничения песочницы
- Движок: `wasmi` с включённым **fuel metering** (лимит инструкций на вызов — защита от бесконечных циклов).
- У модуля нет доступа к файловой системе, сокетам, переменным окружения и ключам ядра.

### Горячая смена транспорта
Инициатор смены отправляет `SwitchTransport { name, wasm_blake3 }` по текущему каналу. Получатель находит локальный `.wasm` с совпадающим `BLAKE3`-хэшем, отвечает `SwitchTransportAck`, после чего оба узла атомарно переключают кодек кадрирования, сохраняя текущую криптосессию без повторного рукопожатия.
