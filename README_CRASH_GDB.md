# Задание 3: краш, core dump, чтение конфигурации и фаззинг

## Что добавлено в mult.c

1. **trigger_crash()** — функция, которая намеренно разыменовывает NULL-указатель и вызывает SIGSEGV. Вызывается только при флаге `--crash` или ключе `crash_test=1` в конфигурации; обычный прогон не затрагивается.
2. **Чтение конфигурации**:
   - `config_defaults()`, `config_parse()`, `config_load_file()`, `config_validate()`;
   - ключи: `node_id`, `node_count`, `group`, `port`, `max_iterations`, `interface_ipv4`, `duration_sec`, `crash_test`;
   - комментарии `#`, пробелы вокруг ключей и значений, строки CRLF;
   - поддержка запуска `./mult --config config.ini` или `./mult config.ini`; обычные позиционные аргументы CLI сохранены и могут переопределять значения из файла;
   - парсер работает с буфером и длиной (`config_parse(data, len, ...)`), не использует `strlen` по входным данным и ограничивает длину строки, что удобно для фаззинга.
3. **Фаззинг**: `fuzz_config.c` включает `mult.c` с `#define MULT_NO_MAIN` и вызывает `config_parse()` на мутированных входных данных. Сборка и запуск:

~~~bash
gcc -O2 -Wno-unused-function -o fuzz_config fuzz_config.c
./fuzz_config 5000000
~~~

Ожидаемый вывод: `fuzz_config: iterations=5000000 accepted=... rejected=... crashes=0`.

Фактический результат проверки: `fuzz_config: iterations=5000000 accepted=107600 rejected=4892410 crashes=0` (0,65 с на 1 млн итераций на тестовой машине).

## Core dump и gdb (Linux)

Собрать отладочную версию:

~~~bash
gcc -g -O0 -o mult mult.c
~~~

Включить core-файлы в текущей оболочке и запустить краш-функцию:

~~~bash
ulimit -c unlimited
cat /proc/sys/kernel/core_pattern
./mult --config config.ini --crash
ls -lh core*
~~~

Если `core_pattern` указывает на `core`, появится файл `core` (или `core.<pid>`). Если используется systemd-coredump (`coredumpctl`), посмотреть дамп можно так:

~~~bash
coredumpctl list
coredumpctl gdb ./mult
~~~

Открыть core в gdb и получить стек:

~~~bash
gdb ./mult core
(gdb) bt
(gdb) bt full
(gdb) frame 0
(gdb) list
~~~

Ожидаемый стек:

~~~
Program terminated with signal SIGSEGV, Segmentation fault.
#0  trigger_crash () at mult.c:...
#1  main (...) at mult.c:...
~~~

Также можно запустить без core-файла:

~~~bash
gdb ./mult
(gdb) run --crash
(gdb) bt
~~~

или одной командой:

~~~bash
gdb -batch -ex "run --crash" -ex "bt" ./mult
~~~

## Проверка конфигурации

Значения, прочитанные из `config.ini`, проверены отдельным тестом: `node_id=0 node_count=3 group=239.1.1.1 port=5000 max_iterations=10000000 interface=192.168.1.10 duration=600 crash=0`.

~~~bash
./mult --config config.ini --crash
~~~

Должно вывести `Crash test: calling trigger_crash()...` и завершиться SIGSEGV. Для обычного запуска без краша:

~~~bash
./mult --config config.ini
~~~

Некорректный файл:

~~~bash
./mult --config bad.ini
~~~

Должен вывести `Config error: line ...: ...` и завершиться с кодом 1 до сетевого обмена.
