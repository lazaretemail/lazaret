<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { useQuery, useQueryClient } from '@tanstack/vue-query'
import { api, ApiError } from '@/api/http'
import type {
  StalwartConnection,
  StalwartDirectory,
  StalwartUser,
  StalwartApproval,
  StalwartApprovalState,
  StalwartAdded,
} from '@/api/types.gen'
import { arr, count, stamp } from '@/format'
import { useSave } from '@/composables/mutate'
import { toast } from '@/composables/toast'
import PageHead from '@/components/PageHead.vue'
import QueryState from '@/components/QueryState.vue'

const qc = useQueryClient()
const query = useQuery({ queryKey: ['stalwart'], queryFn: () => api.get<StalwartConnection>('/settings/stalwart') })
const conn = computed(() => query.data.value)

const form = reactive({ url: '', plain_http: false, mode: 'oauth', service_user: '', secret: '', auto_add: false })
watch(
  conn,
  (c) => {
    if (!c) return
    form.url = c.url
    form.plain_http = c.plain_http
    form.mode = c.mode || 'oauth'
    form.service_user = c.service_user ?? ''
    form.auto_add = c.auto_add
  },
  { immediate: true },
)

const invalidate = [['stalwart'], ['mailboxes']]
const save = useSave({
  run: () => api.put('/settings/stalwart', { ...form }),
  done: 'Stalwart connection saved.',
  invalidate,
})
const remove = useSave({
  run: () => api.del('/settings/stalwart'),
  done: 'Stalwart connection removed.',
  invalidate,
})
const disconnect = useSave({
  run: () => api.post('/settings/stalwart/disconnect'),
  done: 'Disconnected. Stalwart mailboxes stop until it is approved again.',
  invalidate,
})

function forget() {
  if (confirm('Remove the Stalwart connection? Every mailbox added from Stalwart stops collecting.')) {
    remove.mutate()
  }
}

const ready = computed(() => {
  const c = conn.value
  if (!c?.url) return false
  return c.mode === 'password' ? !!c.service_user && c.has_secret : c.connected
})

// ---- approving over OAuth ------------------------------------------------
//
// Stalwart's device flow. We show a code and a link; the administrator approves on
// Stalwart's own page, signed in as the service account; this page polls until it's
// done. No Stalwart password passes through Lazaret.

const approval = ref<StalwartApproval | null>(null)
const approvalNote = ref('')
let timer: ReturnType<typeof setTimeout> | null = null

function stopPolling() {
  if (timer) clearTimeout(timer)
  timer = null
}
onBeforeUnmount(stopPolling)

async function approve() {
  stopPolling()
  approvalNote.value = ''
  try {
    approval.value = await api.post<StalwartApproval>('/settings/stalwart/approve')
    schedule()
  } catch (e) {
    toast.err(e)
  }
}

function schedule() {
  const wait = Math.max(approval.value?.interval ?? 5, 2) * 1000
  timer = setTimeout(poll, wait)
}

async function poll() {
  try {
    const st = await api.post<StalwartApprovalState>('/settings/stalwart/approve/poll')
    switch (st.state) {
      case 'pending':
        schedule()
        return
      case 'connected':
        approval.value = null
        toast.ok(`Connected as ${st.account}.`)
        if (st.warning) approvalNote.value = st.warning
        for (const key of invalidate) qc.invalidateQueries({ queryKey: key })
        return
      default:
        approval.value = null
        approvalNote.value =
          st.error || (st.state === 'denied' ? 'The approval was declined.' : 'The code expired before it was approved.')
    }
  } catch (e) {
    approval.value = null
    toast.err(e)
  }
}

// ---- the directory -------------------------------------------------------

const dir = ref<StalwartDirectory | null>(null)
const dirError = ref<unknown>(null)
const scanning = ref(false)
const chosen = ref<Set<string>>(new Set())

const selectable = computed(() => arr(dir.value?.users).filter((u: StalwartUser) => !u.configured && !u.service))
const allChosen = computed(() => selectable.value.length > 0 && chosen.value.size === selectable.value.length)

async function scan() {
  scanning.value = true
  dirError.value = null
  try {
    dir.value = await api.get<StalwartDirectory>('/settings/stalwart/directory')
    chosen.value = new Set()
  } catch (e) {
    dir.value = null
    dirError.value = e
  } finally {
    scanning.value = false
  }
}

function toggle(id: string) {
  const next = new Set(chosen.value)
  if (next.has(id)) next.delete(id)
  else next.add(id)
  chosen.value = next
}

function toggleAll() {
  chosen.value = allChosen.value ? new Set() : new Set(selectable.value.map((u) => u.id))
}

const adding = ref(false)
async function add(all: boolean) {
  if (all && !confirm(`Add every user on the server (${selectable.value.length} not yet collected)?`)) return
  adding.value = true
  try {
    const out = await api.post<StalwartAdded>('/settings/stalwart/mailboxes', { ids: [...chosen.value], all })
    toast.ok(`${count(out.added)} mailbox${out.added === 1 ? '' : 'es'} added and collecting.`)
    chosen.value = new Set()
    qc.invalidateQueries({ queryKey: ['mailboxes'] })
    await scan()
  } catch (e) {
    toast.err(e)
  } finally {
    adding.value = false
  }
}

const syncing = ref(false)
async function syncNow() {
  syncing.value = true
  try {
    const out = await api.post<{ added: number }>('/settings/stalwart/sync')
    toast.ok(out.added ? `${count(out.added)} new mailbox${out.added === 1 ? '' : 'es'} added.` : 'No new users.')
    for (const key of invalidate) qc.invalidateQueries({ queryKey: key })
  } catch (e) {
    toast.err(e)
  } finally {
    syncing.value = false
  }
}

function errorText(e: unknown): string {
  if (e instanceof ApiError) return e.message
  return e instanceof Error ? e.message : String(e)
}
</script>

<template>
  <PageHead title="Stalwart" hint="One connection to a Stalwart server, for collecting from every user on it." />

  <QueryState :loading="query.isLoading.value" :error="query.error.value">
    <form class="stack panel" @submit.prevent="save.mutate()">
      <div class="grid">
        <div>
          <label for="u">Server</label>
          <input id="u" v-model="form.url" placeholder="https://mail.example.com" required />
        </div>
        <div>
          <label for="m">Sign in with</label>
          <select id="m" v-model="form.mode">
            <option value="oauth">OAuth approval (no password stored)</option>
            <option value="password">Service account password (instant pickup)</option>
          </select>
        </div>
        <template v-if="form.mode === 'password'">
          <div>
            <label for="su">Service account</label>
            <input id="su" v-model="form.service_user" autocomplete="off" placeholder="lazaret@example.com" />
          </div>
          <div>
            <label for="ss">Password</label>
            <input
              id="ss"
              v-model="form.secret"
              type="password"
              autocomplete="new-password"
              :placeholder="conn?.has_secret ? 'stored; leave blank to keep' : ''"
            />
          </div>
        </template>
      </div>

      <label class="inline"><input v-model="form.plain_http" type="checkbox" /> plain HTTP (same host or private network only)</label>
      <label class="inline">
        <input v-model="form.auto_add" type="checkbox" />
        add new Stalwart users automatically (checked every 15 minutes)
      </label>

      <p class="dim tiny">
        Lazaret signs in as a dedicated Stalwart account. Give it exactly three permissions:
        <code>impersonate</code>, <code>sysAccountQuery</code> and <code>sysAccountGet</code>. An
        administrator account works too, but then Lazaret can do everything an administrator can.
      </p>
      <p class="dim tiny">
        <strong>OAuth</strong> stores no Stalwart password, but Stalwart only pushes changes for the
        signed-in account, so new mail is picked up by polling, within about a minute.
        <strong>Password</strong> gets every mailbox its own push stream, so new mail is seen in
        seconds, and Lazaret keeps the password encrypted.
      </p>

      <p v-if="conn?.updated_at" class="dim tiny">
        Last changed {{ stamp(conn.updated_at) }}<template v-if="conn.updated_by"> by {{ conn.updated_by }}</template>.
      </p>
      <div class="row">
        <button class="primary" type="submit" :disabled="save.isPending.value">Save</button>
        <button v-if="conn?.url" class="danger" type="button" @click="forget">Remove</button>
      </div>
    </form>

    <template v-if="conn?.url && conn.mode === 'oauth'">
      <h2>OAuth approval</h2>
      <div class="panel stack">
        <p v-if="conn.connected">
          Connected as <span class="mono">{{ conn.oauth_account }}</span>.
          <button class="link" type="button" @click="approve">Approve again</button>
          <button class="link" type="button" @click="disconnect.mutate()">Disconnect</button>
        </p>
        <template v-if="approval">
          <p>
            Open <a :href="approval.verification_url" target="_blank" rel="noopener noreferrer">{{ approval.verification_url }}</a>,
            sign in as the service account, and enter
          </p>
          <p class="code mono">{{ approval.user_code }}</p>
          <p class="dim tiny">Waiting for approval. This page updates on its own.</p>
        </template>
        <div v-else-if="!conn.connected" class="row">
          <button class="primary" type="button" @click="approve">Connect to Stalwart</button>
        </div>
        <div v-if="approvalNote" class="err">{{ approvalNote }}</div>
      </div>
    </template>

    <h2>Users on this server</h2>
    <div class="panel stack">
      <div class="row wrap">
        <button class="primary" type="button" :disabled="scanning || !ready" @click="scan">
          {{ scanning ? 'Reading…' : dir ? 'Read it again' : 'List users' }}
        </button>
        <button v-if="conn?.auto_add" class="link" type="button" :disabled="syncing || !ready" @click="syncNow">
          {{ syncing ? 'Syncing…' : 'Add new users now' }}
        </button>
        <span v-if="!ready" class="dim tiny">Save the connection and sign in first.</span>
      </div>
      <p v-if="conn?.auto_add && conn.last_sync" class="dim tiny">
        Last automatic sync {{ stamp(conn.last_sync) }}<template v-if="conn.last_sync_error">: {{ conn.last_sync_error }}</template>.
      </p>

      <div v-if="dirError" class="err">{{ errorText(dirError) }}</div>

      <template v-if="dir">
        <p class="dim tiny">
          {{ count(arr(dir.users).length) }} users, {{ count(dir.already_configured) }} already collected here.
        </p>
        <div v-if="selectable.length === 0" class="dim">Every user on this server is already collected.</div>
        <template v-else>
          <div class="row wrap">
            <button class="link" type="button" @click="toggleAll">
              {{ allChosen ? 'Select none' : `Select all ${selectable.length}` }}
            </button>
            <button class="primary" type="button" :disabled="chosen.size === 0 || adding" @click="add(false)">
              {{ adding ? 'Adding…' : `Add ${chosen.size} mailbox${chosen.size === 1 ? '' : 'es'}` }}
            </button>
            <button class="link" type="button" :disabled="adding" @click="add(true)">Add everyone</button>
          </div>
          <table class="dirlist">
            <thead>
              <tr><th class="pick"></th><th>Name</th><th>Address</th><th></th></tr>
            </thead>
            <tbody>
              <tr v-for="u in arr(dir.users)" :key="u.id" :class="{ have: u.configured || u.service }">
                <td class="pick">
                  <input
                    type="checkbox"
                    :checked="chosen.has(u.id)"
                    :disabled="u.configured || u.service"
                    :aria-label="`Collect mail for ${u.email}`"
                    @change="toggle(u.id)"
                  />
                </td>
                <td>{{ u.name }}</td>
                <td class="mono">{{ u.email }}</td>
                <td>
                  <span v-if="u.service" class="tag unknown">Lazaret's account</span>
                  <span v-else-if="u.configured" class="tag ok">collected</span>
                </td>
              </tr>
            </tbody>
          </table>
        </template>
      </template>
    </div>
  </QueryState>
</template>

<style scoped>
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(15rem, 1fr)); gap: .75rem; }
.grid input, .grid select { width: 100%; }
.tiny { font-size: .82rem; }
.row.wrap { flex-wrap: wrap; align-items: center; gap: .75rem; }
.inline { display: flex; align-items: center; gap: .4rem; margin: 0; }
.dirlist .pick { width: 2rem; }
.dirlist tr.have { opacity: .55; }
.code { font-size: 1.6rem; letter-spacing: .15em; margin: .25rem 0; }
code { font-family: var(--mono); font-size: .9em; }
</style>
