# roles/monero_node/files/

Сюда положите официальные бинарники Monero (НЕ коммитятся — см. `.gitignore`):

- `monerod`
- `monero-wallet-rpc`

## Провенанс (обязательно, ВНЕ сервера)

1. Скачайте релиз с https://www.getmonero.org/downloads/ (CLI-архив под платформу сервера).
2. **Проверьте GPG-подпись** хэш-файла ключом **binaryfate** и сверьте sha256 архива
   (см. https://www.getmonero.org/resources/user-guides/verification-allos-advanced.html).
3. Распакуйте `monerod` и `monero-wallet-rpc` сюда.
4. Запишите контрольные суммы для сверки при доставке:

   ```
   sha256sum monerod monero-wallet-rpc > monero.sha256
   ```

Роль `monero_node` при доставке сверяет `monero.sha256` (`sha256sum -c`) — как `foxholed.sha256`.
Не кладите бинарники, не проверив подпись: это узел, ворочающий реальные средства.
