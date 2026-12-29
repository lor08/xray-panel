// Подписки: источники узлов, которые панель обновляет по расписанию.
import {
  h, api, store, refreshState, section, row, inputRow, selectRow, switchRow, pill,
  fmtBytes, fmtDate, fmtRel, openSheet, toast, alertError, confirmAction, toInt, icon,
} from '../core.js';

const USER_AGENTS = [['v2rayN/7.0', 'v2rayN'], ['Happ/3.13.0', 'Happ']];

function statusOf(id) {
  return (store.status && store.status.sources && store.status.sources[id]) || {};
}

function randomHwid() {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  return 'panel-' + Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Только для пустого поля: замена рабочего HWID заняла бы ещё одно место в тарифе. */
function newHwidButton(hwidRow) {
  const btn = h('button.head-btn.icon-only',
    { type: 'button', attrs: { title: 'Создать HWID', 'aria-label': 'Создать HWID' } }, icon('plus'));
  btn.addEventListener('click', () => hwidRow.setValue(randomHwid()));
  return btn;
}

function summary(source, st) {
  if (!source.enabled) return 'обновление выключено';
  if (st.error) return st.error;
  if (!st.lastOk) return 'ещё не обновлялась';
  const parts = ['серверов: ' + (st.count || 0), 'обновлена ' + fmtRel(st.lastOk)];
  const usage = st.usage || {};
  if (usage.total) parts.push(fmtBytes((usage.upload || 0) + (usage.download || 0)) + ' из ' + fmtBytes(usage.total));
  if (usage.expire) parts.push('до ' + fmtDate(usage.expire));
  return parts.join(' · ');
}

function sourceRow(source, onChange) {
  const st = statusOf(source.id);
  const el = row({
    icon: 'link', color: st.error ? 'var(--red)' : 'var(--blue)', title: source.name, sub: summary(source, st), wrap: true,
    aside: st.error ? pill('ошибка', 'red') : null, chevron: true,
    onClick: () => openSourceEditor(source, onChange),
  });
  el.dataset.sourceId = source.id;
  return el;
}

/** Обновляет строки подписок по свежему статусу. */
export function refreshSourceRows(container, onChange) {
  const sources = (store.state && store.state.sources) || [];
  container.querySelectorAll('.row[data-source-id]').forEach((el) => {
    const source = sources.find((s) => s.id === el.dataset.sourceId);
    if (source) el.replaceWith(sourceRow(source, onChange));
  });
}

export function sourcesSection(onChange) {
  const sources = (store.state && store.state.sources) || [];
  if (!sources.length) return null;
  const rows = sources.map((s) => sourceRow(s, onChange));
  return section('Подписки', rows,
    'Удалённый вручную узел вернётся при обновлении подписки, поэтому ненужные узлы лучше выключать.');
}

export function openSourceEditor(source, onChange) {
  const src = source || { name: '', url: '', userAgent: 'v2rayN/7.0', hwid: '', interval: 6, group: '', enabled: true };
  const groups = (store.state && store.state.groups) || [];
  const agents = USER_AGENTS.some(([v]) => v === src.userAgent) ? USER_AGENTS : USER_AGENTS.concat([[src.userAgent, src.userAgent]]);

  const nameR = inputRow('Название', src.name, { placeholder: 'Мой сервис' });
  const urlR = inputRow('Ссылка', src.url, { placeholder: 'https://…', mono: true });
  const agentR = selectRow('Представляться как', src.userAgent, agents);
  const hwidR = inputRow('HWID', src.hwid, { placeholder: 'не отправлять', mono: true });
  if (!src.hwid) hwidR.appendChild(newHwidButton(hwidR));
  const intervalR = inputRow('Интервал, ч', src.interval, { type: 'number', inputmode: 'numeric' });
  const groupR = selectRow('Новые узлы — в группу', src.group || '', [['', 'не добавлять']].concat(groups.map((g) => [g.id, g.name])));
  const enabledR = switchRow('Обновлять автоматически', src.enabled !== false, null);

  const changed = async (ctl, message) => {
    await refreshState();
    ctl.close(true);
    toast(message);
    onChange();
  };

  const refreshNow = async (ctl) => {
    ctl.setBusy(true);
    try {
      const st = await api('POST', '/api/sources/' + source.id + '/refresh');
      if (st.error) throw new Error(st.error);
      await changed(ctl, 'Серверов: ' + st.count);
    } catch (e) {
      ctl.setBusy(false);
      alertError(e, 'Не удалось обновить');
    }
  };

  const splitByCountry = async (ctl) => {
    try {
      const { added } = await api('POST', '/api/sources/' + source.id + '/groups');
      await changed(ctl, added.length ? 'Создано групп: ' + added.length : 'Все страны уже разложены');
    } catch (e) { alertError(e, 'Не удалось создать группы'); }
  };

  const remove = async (ctl) => {
    const ok = await confirmAction({
      title: 'Удалить подписку?', message: 'Её узлы тоже будут удалены, в том числе из групп.', confirmText: 'Удалить',
    });
    if (!ok) return;
    try {
      await api('DELETE', '/api/sources/' + source.id);
      await changed(ctl, 'Подписка удалена');
    } catch (e) { alertError(e, 'Не удалось удалить'); }
  };

  openSheet({
    title: source ? 'Подписка' : 'Новая подписка',
    doneText: 'Сохранить',
    build(body, ctl) {
      body.appendChild(section('Источник', [nameR, urlR, agentR, hwidR],
        'HWID нужен сервисам с учётом устройств. Не меняйте его без причины: новый HWID обычно занимает ещё одно место в тарифе.'));
      body.appendChild(section('Обновление', [enabledR, intervalR, groupR],
        'Узел, пропавший из подписки, удаляется через неделю.'));
      if (!source) return;
      const notes = statusOf(source.id).notes || [];
      if (notes.length) body.appendChild(section('Пропущены', notes.map((n) => row({ title: n, wrap: true }))));
      body.appendChild(section('', [
        row({ icon: 'restart', color: 'var(--blue)', title: 'Обновить сейчас', onClick: () => refreshNow(ctl) }),
        row({
          icon: 'groups', color: 'var(--indigo)', title: 'Разложить по странам', wrap: true,
          sub: 'группа на каждую страну; новые серверы попадут в свою сами', onClick: () => splitByCountry(ctl),
        }),
        row({ icon: 'trash', color: 'var(--red)', title: 'Удалить', destructive: true, onClick: () => remove(ctl) }),
      ]));
    },
    async onDone(ctl) {
      const payload = {
        name: nameR.getValue(), url: urlR.getValue(), userAgent: agentR.getValue(), hwid: hwidR.getValue(),
        interval: toInt(intervalR.getValue(), 6), group: groupR.getValue(), enabled: enabledR.getValue(),
      };
      ctl.setBusy(true);
      try {
        const { status } = source
          ? await api('PUT', '/api/sources/' + source.id, payload)
          : await api('POST', '/api/sources', payload);
        await changed(ctl, status.error || !status.count ? 'Подписка сохранена' : 'Серверов: ' + status.count);
        if (status.error) alertError(new Error(status.error), 'Подписка пока не загрузилась');
      } catch (e) {
        ctl.setBusy(false);
        alertError(e, 'Не удалось сохранить');
      }
    },
  });
}
