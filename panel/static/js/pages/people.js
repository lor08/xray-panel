// Люди: вход для них, кому какие страны доступны, личные ссылки и трафик.
import {
  h, clear, api, onStatus, store, loadState, refreshState,
  fmtBytes, fmtRel, section, row, inputRow, selectRow, switchRow, copyText, dot, emptyState, skeleton,
  openSheet, toast, alertError, confirmAction, toInt,
} from '../core.js';
import { createPageEl } from '../shell.js';

const ACCESS = [['none', 'никому'], ['all', 'всем'], ['selected', 'выбранным']];
const TRANSPORTS = [['tcp', 'TCP'], ['xhttp', 'XHTTP']];
const ONLINE_SECONDS = 90;

const people = () => (store.state && store.state.people) || [];
const groups = () => (store.state && store.state.groups) || [];
const server = () => (store.state && store.state.peopleServer) || {};
const statusOf = (id) => (store.status && store.status.people && store.status.people[id]) || {};
const sharedGroups = () => groups().filter((g) => g.people !== 'none' && g.enabled !== false);
const isOnline = (st) => !!st.lastSeen && Date.now() / 1000 - st.lastSeen < ONLINE_SECONDS;

function summary(person) {
  if (person.enabled === false) return 'доступ отключён';
  const st = statusOf(person.id);
  if (!st.lastSeen) return 'ещё не подключались';
  return (isOnline(st) ? 'в сети' : 'активность ' + fmtRel(st.lastSeen))
    + ' · ' + fmtBytes((st.up || 0) + (st.down || 0)) + ' за месяц';
}

async function finish(ctl, message, onChange) {
  await refreshState();
  ctl.close(true);
  toast(message);
  onChange();
}

/* ---------------- Вход ---------------- */

function serverSection(onChange) {
  const s = server();
  return section('Вход для людей', [row({
    icon: 'server', color: s.enabled ? 'var(--green)' : 'var(--gray)', chevron: true, wrap: true,
    title: s.enabled ? s.address + ':' + s.port : 'Выключен',
    sub: s.enabled ? 'маскировка под ' + s.serverName : 'настройте, чтобы ссылки заработали',
    onClick: () => openServerEditor(onChange),
  })]);
}

function openServerEditor(onChange) {
  const s = server();
  const enabledR = switchRow('Включён', !!s.enabled, null);
  const addressR = inputRow('Адрес сервера', s.address, { placeholder: 'vpn.example.com', mono: true });
  const portR = inputRow('Порт', s.port || 443, { type: 'number', inputmode: 'numeric' });
  const nameR = inputRow('Домен маскировки', s.serverName, { placeholder: 'vpn.example.com', mono: true });
  const subR = inputRow('Адрес подписок', s.subscriptionUrl, { placeholder: 'https://sub.example.com', mono: true });
  const titleR = inputRow('Название', s.title, { placeholder: 'VPN' });
  const targetR = inputRow('Сайт-маска', s.target, { placeholder: 'домен маскировки:443', mono: true });
  const appsR = switchRow('Хранить приложения на сервере', s.hostApps !== false, null);
  let transport = s.transport || 'tcp';
  const transportR = selectRow('Транспорт', transport, TRANSPORTS, (value) => { transport = value; });
  openSheet({
    title: 'Вход для людей',
    doneText: 'Сохранить',
    build(body) {
      body.appendChild(section('', [enabledR, addressR, portR, transportR],
        'XHTTP открывает меньше соединений и реже попадает под ограничения, но его поддерживают не все приложения. После смены адреса, порта или транспорта людям нужно обновить подписку.'));
      body.appendChild(section('Подписки', [subR, titleR, appsR],
        'Название увидят люди в своём приложении. Приложения (около 600 МБ) люди скачают со страницы подписки, даже если GitHub у них не открывается; панель сама обновляет их и сверяет контрольные суммы.'));
      body.appendChild(section('Маскировка', [nameR, targetR],
        'Посторонние увидят на этом порту сайт-маску. Он должен работать по HTTPS (TLS 1.3): без него никто не подключится.'));
    },
    async onDone(ctl) {
      ctl.setBusy(true);
      try {
        await api('PUT', '/api/people-server', {
          subscriptionUrl: subR.getValue(), title: titleR.getValue(),
          enabled: enabledR.getValue(), address: addressR.getValue(), port: toInt(portR.getValue(), 443),
          serverName: nameR.getValue(), target: targetR.getValue(), transport, hostApps: appsR.getValue(),
        });
        await finish(ctl, 'Применено', onChange);
      } catch (e) {
        ctl.setBusy(false);
        alertError(e, 'Не удалось сохранить');
      }
    },
  });
}

/* ---------------- Страны ---------------- */

function locationsSection(onChange) {
  const rows = groups().map((g) => {
    const r = selectRow(g.name, g.people || 'none', ACCESS, async (value) => {
      try {
        await api('PUT', '/api/groups/' + encodeURIComponent(g.id), { people: value });
        await refreshState();
        toast('Применено');
      } catch (e) { alertError(e, 'Не удалось изменить'); }
      onChange();
    });
    return r;
  });
  if (!rows.length) {
    rows.push(emptyState('Нет групп', 'Разложите подписку по странам в разделе «Узлы» или создайте группу.', 'groups'));
  }
  return section('Кому доступны страны', rows,
    '«Выбранным» — страна появится только у тех, кому вы включите её лично. Если все серверы страны недоступны, она не работает и не подменяется другой.');
}

/* ---------------- Человек ---------------- */

function linkRow({ name, link }) {
  return row({
    icon: 'copy', color: 'var(--teal)', title: name,
    onClick: async () => {
      const ok = await copyText(link);
      toast(ok ? 'Ссылка скопирована' : 'Не удалось скопировать', ok ? 'ok' : 'err');
    },
  });
}

function openPersonEditor(person, onChange) {
  const nameR = inputRow('Имя', person ? person.name : '', { placeholder: 'Мама' });
  const noteR = inputRow('Заметка', person ? person.note : '', { placeholder: 'не задана' });
  const enabledR = switchRow('Доступ включён', !person || person.enabled !== false, null);
  const overrides = (person && person.overrides) || {};
  const used = person ? (statusOf(person.id).groups || {}) : {};
  const locations = sharedGroups().map((g) => {
    const common = g.people === 'all';
    const traffic = used[g.id] ? fmtBytes(used[g.id].up + used[g.id].down) + ' за месяц' : null;
    return { id: g.id, common, el: switchRow(g.name, overrides[g.id] ?? common, null, { sub: traffic }) };
  });
  const linksBox = h('div');

  const showLinks = ({ links: list, subscription, qr }) => {
    clear(linksBox);
    if (subscription) {
      linksBox.appendChild(section('Подписка', [
        h('div', { style: 'padding:14px;text-align:center' },
          h('img', { attrs: { src: qr, alt: 'QR-код подписки' }, style: 'width:200px;border-radius:8px' })),
        linkRow({ name: 'Скопировать ссылку', link: subscription }),
      ], 'Одна ссылка на все страны, список обновляется сам. Если открыть её в браузере, покажется инструкция.'));
    }
    if (!list.length) return;
    linksBox.appendChild(section('Отдельные ссылки', list.map(linkRow),
      server().enabled ? 'Ссылки личные: по ним видно, чей это трафик. Нажмите, чтобы скопировать.'
        : 'Вход для людей выключен, ссылки пока не работают.'));
  };

  const reissue = async () => {
    const ok = await confirmAction({
      title: 'Выпустить ссылки заново?', message: 'Старые ссылки сразу перестанут работать на всех устройствах человека.',
      confirmText: 'Выпустить заново',
    });
    if (!ok) return;
    try {
      showLinks(await api('POST', '/api/people/' + person.id + '/reissue'));
      await refreshState();
      toast('Ссылки обновлены');
    } catch (e) { alertError(e, 'Не удалось обновить ссылки'); }
  };

  const remove = async (ctl) => {
    const ok = await confirmAction({ title: 'Удалить: ' + person.name + '?', message: 'Доступ прекратится сразу.', confirmText: 'Удалить' });
    if (!ok) return;
    try {
      await api('DELETE', '/api/people/' + person.id);
      await finish(ctl, 'Удалено', onChange);
    } catch (e) { alertError(e, 'Не удалось удалить'); }
  };

  openSheet({
    title: person ? person.name : 'Новый человек',
    doneText: 'Сохранить',
    build(body, ctl) {
      body.appendChild(section('', [nameR, noteR, enabledR]));
      if (locations.length) body.appendChild(section('Доступные страны', locations.map((l) => l.el)));
      if (!person) return;
      body.appendChild(linksBox);
      api('GET', '/api/people/' + person.id + '/links').then(showLinks)
        .catch((e) => alertError(e, 'Не удалось получить ссылки'));
      body.appendChild(section('', [
        row({ icon: 'restart', color: 'var(--orange)', title: 'Выпустить ссылки заново', onClick: reissue }),
        row({ icon: 'trash', color: 'var(--red)', title: 'Удалить', destructive: true, onClick: () => remove(ctl) }),
      ]));
    },
    async onDone(ctl) {
      const payload = { name: nameR.getValue(), note: noteR.getValue(), enabled: enabledR.getValue(), overrides: {} };
      locations.forEach((l) => {
        if (l.el.getValue() !== l.common) payload.overrides[l.id] = l.el.getValue();
      });
      ctl.setBusy(true);
      try {
        if (person) await api('PUT', '/api/people/' + person.id, payload);
        else await api('POST', '/api/people', payload);
        await finish(ctl, person ? 'Применено' : 'Добавлено', onChange);
      } catch (e) {
        ctl.setBusy(false);
        alertError(e, 'Не удалось сохранить');
      }
    },
  });
}

/* ---------------- Страница ---------------- */

export function createPage() {
  const page = createPageEl({ title: 'Люди' });
  const body = h('div');
  page.content.appendChild(body);
  body.appendChild(skeleton(4));
  page.setAction({ icon: 'plus', onClick: () => openPersonEditor(null, () => render()) });

  function personRow(p) {
    const el = row({
      lead: dot(p.enabled === false ? null : isOnline(statusOf(p.id)) ? true : null),
      title: p.name, sub: summary(p), chevron: true, onClick: () => openPersonEditor(p, () => render()),
    });
    el.dataset.personId = p.id;
    return el;
  }

  function render() {
    clear(body);
    const list = people();
    body.appendChild(section('Люди', list.length ? list.map(personRow)
      : emptyState('Пока никого', 'Добавьте человека, и панель создаст для него личные ссылки.', 'users')));
    body.appendChild(serverSection(() => render()));
    body.appendChild(locationsSection(() => render()));
  }

  const unsub = onStatus(() => {
    body.querySelectorAll('.row[data-person-id]').forEach((el) => {
      const p = people().find((x) => x.id === el.dataset.personId);
      if (p) el.replaceWith(personRow(p));
    });
  });

  loadState().then(render).catch((e) => {
    clear(body);
    body.appendChild(section('', emptyState('Ошибка загрузки', (e && e.message) || '', 'warnTriangle')));
  });

  return { el: page.el, destroy() { unsub(); } };
}
