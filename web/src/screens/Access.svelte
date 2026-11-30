<script lang="ts">
  import Icon from '../components/Icon.svelte';
  import IconButton from '../components/IconButton.svelte';
  import FormDialog from '../components/FormDialog.svelte';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { api, type AdminShare, type AdminUser, type AuditEvent, type Group, type Level, type Rule } from '../lib/api';
  import { navigate } from '../lib/router.svelte';
  import { session, refreshShares } from '../lib/session.svelte';
  import { formatStamp } from '../lib/format';
  import { shareHue } from '../lib/colors';
  import { messageOf, toast, toastError } from '../lib/toast.svelte';

  let { tab, shareId }: { tab: 'shares' | 'people' | 'groups' | 'audit'; shareId: number | null } = $props();

  let shares = $state<AdminShare[]>([]);
  let roots = $state<string[]>([]);
  let users = $state<AdminUser[]>([]);
  let groups = $state<Group[]>([]);
  let rules = $state<Rule[]>([]);
  /** The share the rules in `rules` belong to. */
  let rulesOf = $state<number | null>(null);
  let events = $state<AuditEvent[]>([]);
  let more = $state(true);
  let loaded = $state(false);
  let error = $state('');

  type Dialog =
    | { kind: 'newShare' }
    | { kind: 'deleteShare'; item: AdminShare }
    | { kind: 'addRule' }
    | { kind: 'removeRule'; item: Rule }
    | { kind: 'newUser' }
    | { kind: 'userPassword'; item: AdminUser }
    | { kind: 'deleteUser'; item: AdminUser }
    | { kind: 'newGroup' }
    | { kind: 'deleteGroup'; item: Group }
    | { kind: 'addMember'; item: Group };
  let dialog = $state<Dialog | null>(null);

  const selected = $derived(shares.find((s) => s.id === shareId) ?? null);
  const LEVELS: Level[] = ['read', 'write', 'admin'];
  const levelLabel: Record<Level, string> = { read: 'Can view', write: 'Can change', admin: 'Manages' };

  async function load() {
    try {
      const [s, u, g] = await Promise.all([api.admin.shares(), api.admin.users(), api.admin.groups()]);
      shares = s.shares;
      roots = s.roots ?? [];
      users = u;
      groups = g;
      error = '';
    } catch (e) {
      error = messageOf(e);
    } finally {
      loaded = true;
    }
  }
  $effect(() => {
    void load();
  });

  // The first share is open when none is chosen.
  $effect(() => {
    if (tab === 'shares' && shareId === null && shares[0]) navigate(`/access/shares/${shares[0].id}`, true);
  });

  async function loadRules(id: number) {
    try {
      const list = await api.admin.rules(id);
      // Moving between shares quickly must not put one share's rules under another.
      if (selected?.id !== id) return;
      rules = list;
      rulesOf = id;
    } catch (e) {
      if (selected?.id === id) error = messageOf(e);
    }
  }
  $effect(() => {
    if (tab === 'shares' && selected) void loadRules(selected.id);
    else {
      rules = [];
      rulesOf = null;
    }
  });
  const rulesReady = $derived(selected !== null && rulesOf === selected.id);

  let loadingOlder = $state(false);
  async function loadAudit(reset: boolean) {
    loadingOlder = true;
    try {
      const page = await api.admin.audit(reset ? 0 : (events[events.length - 1]?.id ?? 0), 100);
      events = reset ? page : [...events, ...page];
      more = page.length === 100;
    } catch (e) {
      error = messageOf(e);
    } finally {
      loadingOlder = false;
    }
  }
  $effect(() => {
    if (tab === 'audit') void loadAudit(true);
  });

  // ---- shares ----
  async function newShare(v: Record<string, string>) {
    const s = await api.admin.createShare(v['name'] ?? '', v['path'] ?? '');
    dialog = null;
    toast(`Published “${s.name}”. Nobody can open it until you give access`);
    await Promise.all([load(), refreshShares()]);
    navigate(`/access/shares/${s.id}`);
  }
  async function deleteShare(s: AdminShare) {
    await api.admin.deleteShare(s.id);
    dialog = null;
    toast(`Stopped sharing “${s.name}”. Its files are untouched`);
    await Promise.all([load(), refreshShares()]);
    navigate('/access/shares', true);
  }

  // ---- rules ----
  const principals = $derived([
    ...users.map((u) => ({ value: `u${u.id}`, label: `${u.name}${u.disabled ? ' (turned off)' : ''}` })),
    ...groups.map((g) => ({ value: `g${g.id}`, label: `${g.name} (group)` })),
  ]);
  async function addRule(v: Record<string, string>) {
    if (!selected) return;
    const who = v['who'] ?? '';
    const id = Number(who.slice(1));
    await api.admin.setRule(selected.id, {
      ...(who.startsWith('u') ? { userId: id } : { groupId: id }),
      level: (v['level'] ?? 'read') as Level,
      deny: v['effect'] === 'deny',
    });
    dialog = null;
    await Promise.all([loadRules(selected.id), refreshShares()]);
  }
  async function setLevel(r: Rule, level: Level) {
    if (!selected) return;
    try {
      await api.admin.setRule(selected.id, { ...(r.userId ? { userId: r.userId } : { groupId: r.groupId }), level, deny: r.deny });
      await Promise.all([loadRules(selected.id), refreshShares()]);
    } catch (e) {
      toastError(messageOf(e));
      await loadRules(selected.id);
    }
  }
  async function removeRule(r: Rule) {
    if (!selected) return;
    await api.admin.removeRule(selected.id, r.userId ? { userId: r.userId } : { groupId: r.groupId });
    dialog = null;
    await Promise.all([loadRules(selected.id), refreshShares()]);
  }

  // ---- people ----
  async function newUser(v: Record<string, string>) {
    await api.admin.createUser(v['name'] ?? '', v['password'] ?? '', v['role'] === 'admin');
    dialog = null;
    toast(`Added ${v['name']}`);
    await load();
  }
  async function toggleUser(u: AdminUser) {
    try {
      await api.admin.setDisabled(u.id, !u.disabled);
      toast(u.disabled ? `${u.name} can sign in again` : `${u.name} was signed out and cannot sign in`);
    } catch (e) {
      toastError(messageOf(e));
    }
    await load();
  }
  async function userPassword(u: AdminUser, v: Record<string, string>) {
    await api.admin.setPassword(u.id, v['password'] ?? '');
    dialog = null;
    toast(`New password set for ${u.name}. They were signed out`);
  }
  async function deleteUser(u: AdminUser) {
    await api.admin.deleteUser(u.id);
    dialog = null;
    toast(`Removed ${u.name}`);
    await load();
  }

  // ---- groups ----
  async function newGroup(v: Record<string, string>) {
    await api.admin.createGroup(v['name'] ?? '');
    dialog = null;
    await load();
  }
  async function deleteGroup(g: Group) {
    await api.admin.deleteGroup(g.id);
    dialog = null;
    await load();
  }
  async function addMember(g: Group, v: Record<string, string>) {
    await api.admin.addMember(g.id, v['user'] ?? '');
    dialog = null;
    await load();
  }
  async function removeMember(g: Group, name: string) {
    const u = users.find((x) => x.name === name);
    if (!u) return;
    try {
      await api.admin.removeMember(g.id, u.id);
    } catch (e) {
      toastError(messageOf(e));
    }
    await load();
  }

  const subtabs = [
    ['shares', 'Shares', '/access/shares'],
    ['people', 'People', '/access/people'],
    ['groups', 'Groups', '/access/groups'],
    ['audit', 'Audit log', '/access/audit'],
  ] as const;
</script>

<svelte:head><title>Access · PotatoDrive</title></svelte:head>

<div class="page">
  <div class="page-head">
    <div>
      <h1>Access</h1>
      <p class="sub">Which folders are published, and who may do what in them</p>
    </div>
  </div>

  <nav class="subnav" aria-label="Access sections">
    {#each subtabs as [key, label, href] (key)}
      <a class="tab" {href} aria-current={tab === key ? 'page' : undefined}>{label}</a>
    {/each}
  </nav>

  {#if error}
    <div class="alert neg" role="alert"><Icon name="alert" small /><span>{error}</span></div>
  {/if}

  {#if tab === 'shares'}
    <div class="split">
      <section class="card share-list" aria-label="Shares">
        {#each shares as s (s.id)}
          <a class="share-item" href="/access/shares/{s.id}" aria-current={s.id === shareId ? 'true' : undefined}>
            <span class="swatch" style:--hue={shareHue(s.id)}></span>
            <span class="sn"><b>{s.name}</b><span title={s.path}>{s.path}</span></span>
          </a>
        {/each}
        <button type="button" class="btn quiet" onclick={() => (dialog = { kind: 'newShare' })}><Icon name="plus" />Publish a folder</button>
      </section>

      {#if selected}
        <section class="card" aria-labelledby="h-share">
          <div class="detail-head">
            <div>
              <h2 id="h-share"><span class="swatch" style:--hue={shareHue(selected.id)}></span>{selected.name}</h2>
              <div class="path">{selected.path}</div>
            </div>
            <button type="button" class="btn danger" onclick={() => (dialog = { kind: 'deleteShare', item: selected })}>Stop sharing</button>
          </div>
          {#each rulesReady ? rules : [] as r (`${r.userId ?? 0}-${r.groupId ?? 0}`)}
            <div class="rule">
              <div class="who">
                <Icon name={r.groupId ? 'users' : 'user'} />
                <div><b>{r.name}</b>{#if r.groupId}<span> · group</span>{/if}{#if r.deny}<span> · denied</span>{/if}</div>
              </div>
              <div class="select">
                <select class="input" aria-label="Access of {r.name}" value={r.level} onchange={(e) => setLevel(r, e.currentTarget.value as Level)}>
                  {#each LEVELS as l (l)}<option value={l}>{r.deny ? `Denied: ${levelLabel[l].toLowerCase()}` : levelLabel[l]}</option>{/each}
                </select>
                <Icon name="chevron-down" small />
              </div>
              <IconButton icon="x" label="Remove {r.name}" tipLeft onclick={() => (dialog = { kind: 'removeRule', item: r })} />
            </div>
          {:else}
            {#if rulesReady}<div class="rule"><p class="sub">Nobody can open this share yet</p></div>{/if}
          {/each}
          <div class="rule-foot">
            <p>A denial always wins over an allowance. Administrators of the server cannot open files unless they are given access here</p>
            <button type="button" class="btn secondary" onclick={() => (dialog = { kind: 'addRule' })}><Icon name="plus" />Add person or group</button>
          </div>
        </section>
      {:else if loaded}
        <section class="card empty">
          <h2>No shares published</h2>
          <p>Publish a folder from this computer to let people open it from the web, SFTP and WebDAV.</p>
          <button type="button" class="btn secondary" onclick={() => (dialog = { kind: 'newShare' })}><Icon name="plus" />Publish a folder</button>
        </section>
      {/if}
    </div>
  {:else if tab === 'people'}
    <section class="card section" aria-label="People">
      <div class="rows">
        {#each users as u (u.id)}
          <div class="srow">
            <div class="t">
              <b>{u.name}</b>
              <span>{u.admin ? 'Administrator' : 'Member'}{u.disabled ? ' · turned off' : ''}</span>
            </div>
            <div class="r">
              <button type="button" class="btn quiet" aria-label="Set password for {u.name}" onclick={() => (dialog = { kind: 'userPassword', item: u })}>Set password</button>
              <button type="button" class="btn quiet" aria-label="{u.disabled ? 'Turn on' : 'Turn off'} {u.name}" disabled={u.id === session.user?.id} onclick={() => toggleUser(u)}>{u.disabled ? 'Turn on' : 'Turn off'}</button>
              <IconButton icon="trash" label="Remove {u.name}" tipLeft disabled={u.id === session.user?.id} onclick={() => (dialog = { kind: 'deleteUser', item: u })} />
            </div>
          </div>
        {/each}
        <div class="srow">
          <p class="sub">People sign in with a name and a password. They can add a passkey later</p>
          <div class="r"><button type="button" class="btn secondary" onclick={() => (dialog = { kind: 'newUser' })}><Icon name="plus" />Add person</button></div>
        </div>
      </div>
    </section>
  {:else if tab === 'groups'}
    <section class="card section" aria-label="Groups">
      <div class="rows">
        {#each groups as g (g.id)}
          <div class="srow">
            <div class="t">
              <b>{g.name}</b>
              <span>{g.members.length === 0 ? 'No members' : g.members.length === 1 ? '1 member' : `${g.members.length} members`}</span>
              {#if g.members.length > 0}
                <div class="chips">
                  {#each g.members as m (m)}
                    <button type="button" class="chip" aria-label="Remove {m} from {g.name}" onclick={() => removeMember(g, m)}>{m}<Icon name="x" small /></button>
                  {/each}
                </div>
              {/if}
            </div>
            <div class="r">
              <button type="button" class="btn quiet" aria-label="Add member to {g.name}" onclick={() => (dialog = { kind: 'addMember', item: g })}>Add member</button>
              <IconButton icon="trash" label="Remove the group {g.name}" tipLeft onclick={() => (dialog = { kind: 'deleteGroup', item: g })} />
            </div>
          </div>
        {/each}
        <div class="srow">
          <p class="sub">A group lets you give the same access to several people at once</p>
          <div class="r"><button type="button" class="btn secondary" onclick={() => (dialog = { kind: 'newGroup' })}><Icon name="plus" />Add group</button></div>
        </div>
      </div>
    </section>
  {:else}
    <section class="card" aria-label="Audit log">
      {#each events as ev (ev.id)}
        <div class="auditrow">
          <span class="when">{formatStamp(ev.at)}</span>
          <span>{ev.actor}</span>
          <span class="what">{ev.action}{ev.target ? ` · ${ev.target}` : ''}{ev.detail ? ` · ${ev.detail}` : ''}</span>
          <span class="ip">{ev.ip}<span class="out {ev.outcome}">{ev.outcome === 'ok' ? '' : ` ${ev.outcome}`}</span></span>
        </div>
      {:else}
        {#if loaded}<div class="empty"><h2>Nothing recorded yet</h2></div>{/if}
      {/each}
      {#if more && events.length > 0}
        <div class="rule-foot"><button type="button" class="btn secondary" disabled={loadingOlder} onclick={() => loadAudit(false)}>Show older</button></div>
      {/if}
    </section>
  {/if}
</div>

{#if dialog?.kind === 'newShare'}
  <FormDialog
    title="Publish a folder"
    intro={roots.length === 0
      ? 'This server was started without folders that can be published from here. Use the potatod command instead.'
      : `The folder must be inside one of: ${roots.join(', ')}`}
    confirmLabel="Publish"
    fields={[
      { name: 'name', label: 'Name people will see', hint: 'Letters, digits, dot, dash and underscore' },
      { name: 'path', label: 'Folder on this computer', mono: true, hint: 'The full path, such as /srv/photos or D:\\Photos' },
    ]}
    onsubmit={newShare}
    oncancel={() => (dialog = null)}
  />
{:else if dialog?.kind === 'deleteShare'}
  {@const s = dialog.item}
  <ConfirmDialog title="Stop sharing “{s.name}”?" confirmLabel="Stop sharing" danger onconfirm={() => deleteShare(s)} oncancel={() => (dialog = null)}>
    <p>People lose access, and its share links stop working. The files in the folder are not deleted.</p>
  </ConfirmDialog>
{:else if dialog?.kind === 'addRule' && selected}
  <FormDialog
    title="Give access to “{selected.name}”"
    confirmLabel="Add"
    fields={[
      { name: 'who', label: 'Person or group', type: 'select', value: '', placeholder: 'Choose', options: principals },
      {
        name: 'level',
        label: 'Level',
        type: 'select',
        value: 'read',
        options: LEVELS.map((l) => ({ value: l, label: levelLabel[l] })),
        hint: 'Changing includes viewing. Managing includes both, and lets someone make share links',
      },
      {
        name: 'effect',
        label: 'Effect',
        type: 'select',
        value: 'allow',
        options: [
          { value: 'allow', label: 'Allow' },
          { value: 'deny', label: 'Deny' },
        ],
        hint: 'A denial blocks this level and everything above it, even if another rule allows it',
      },
    ]}
    onsubmit={addRule}
    oncancel={() => (dialog = null)}
  />
{:else if dialog?.kind === 'removeRule'}
  {@const r = dialog.item}
  <ConfirmDialog title="Remove {r.name}?" confirmLabel="Remove" danger onconfirm={() => removeRule(r)} oncancel={() => (dialog = null)}>
    <p>{r.name} no longer has a rule in this share.</p>
  </ConfirmDialog>
{:else if dialog?.kind === 'newUser'}
  <FormDialog
    title="Add a person"
    confirmLabel="Add"
    fields={[
      { name: 'name', label: 'Name', autocomplete: 'off', hint: 'Letters, digits, dot, dash and underscore' },
      { name: 'password', label: 'First password', type: 'password', autocomplete: 'new-password', hint: 'At least 12 characters. They can change it after signing in' },
      { name: 'role', label: 'Role', type: 'select', value: 'member', options: [{ value: 'member', label: 'Member' }, { value: 'admin', label: 'Administrator' }], hint: 'Administrators manage shares and people' },
    ]}
    onsubmit={newUser}
    oncancel={() => (dialog = null)}
  />
{:else if dialog?.kind === 'userPassword'}
  {@const u = dialog.item}
  <FormDialog
    title="Set a new password for {u.name}"
    intro="They are signed out everywhere."
    confirmLabel="Set password"
    fields={[{ name: 'password', label: 'New password', type: 'password', autocomplete: 'new-password', hint: 'At least 12 characters' }]}
    onsubmit={(v) => userPassword(u, v)}
    oncancel={() => (dialog = null)}
  />
{:else if dialog?.kind === 'deleteUser'}
  {@const u = dialog.item}
  <ConfirmDialog title="Remove {u.name}?" confirmLabel="Remove" danger onconfirm={() => deleteUser(u)} oncancel={() => (dialog = null)}>
    <p>Their account, passkeys, keys and tokens are deleted. Files they uploaded stay where they are.</p>
  </ConfirmDialog>
{:else if dialog?.kind === 'newGroup'}
  <FormDialog title="Add a group" confirmLabel="Add" fields={[{ name: 'name', label: 'Name' }]} onsubmit={newGroup} oncancel={() => (dialog = null)} />
{:else if dialog?.kind === 'deleteGroup'}
  {@const g = dialog.item}
  <ConfirmDialog title="Remove the group {g.name}?" confirmLabel="Remove" danger onconfirm={() => deleteGroup(g)} oncancel={() => (dialog = null)}>
    <p>Rules that name this group are removed. The people in it are kept.</p>
  </ConfirmDialog>
{:else if dialog?.kind === 'addMember'}
  {@const g = dialog.item}
  <FormDialog
    title="Add to {g.name}"
    confirmLabel="Add"
    fields={[
      {
        name: 'user',
        label: 'Person',
        type: 'select',
        value: '',
        placeholder: 'Choose',
        options: users.filter((u) => !g.members.includes(u.name)).map((u) => ({ value: u.name, label: u.name })),
      },
    ]}
    onsubmit={(v) => addMember(g, v)}
    oncancel={() => (dialog = null)}
  />
{/if}
