# roles/bitcoin_node/files/

Сюда положите официальный бинарник Bitcoin Core (НЕ коммитится — см. `.gitignore`):

- `bitcoind`

## Провенанс (обязательно, ВНЕ сервера)

1. Скачайте релиз с https://bitcoincore.org/en/download/ под платформу сервера.
2. **Проверьте `SHA256SUMS` + `SHA256SUMS.asc`** ключами Bitcoin Core builder-keys
   (см. https://github.com/bitcoin-core/guix.sigs) и сверьте sha256 архива.
3. Распакуйте `bitcoind` сюда.
4. Запишите контрольную сумму для сверки при доставке:

   ```
   sha256sum bitcoind > bitcoin.sha256
   ```

Роль `bitcoin_node` при доставке сверяет `bitcoin.sha256` (`sha256sum -c`).

> Примечание: для BTC-бэкенда neutrino (дефолт) отдельный узел НЕ требуется. Эта роль — для пути
> «свой полный узел» (например, чтобы neutrino подключался к вашему bitcoind по его onion, требует
> `-blockfilterindex=1 -peerblockfilters=1`, уже включены). electrs/Electrum-сервер — вне этой роли.
