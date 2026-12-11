import assert from 'node:assert/strict'
import path from 'node:path'
import { after, afterEach, beforeEach, describe, it, mock } from 'node:test'

import * as constants from '@haraka/constants'
import * as net_utils from '@haraka/net-utils'
import { makeConnection, makePlugin } from '@haraka/test-fixtures'
import * as tlds from '@haraka/tld'
import ipaddr from 'ipaddr.js'

// DNS answers keyed by query name; any other name is NXDOMAIN
const dnsAnswers = new Map()
beforeEach(() => {
  dnsAnswers.clear()
  mock.method(net_utils.getDnsResolver(), 'resolve4', async (name) => {
    if (dnsAnswers.has(name)) return dnsAnswers.get(name)
    throw Object.assign(new Error(`queryA ENOTFOUND ${name}`), {
      code: 'ENOTFOUND',
    })
  })
})
afterEach(() => mock.restoreAll())

// A dedicated redis db keeps this file's keys away from sibling plugins'
// test data; flushDb() before each test gives every case a clean slate.
const REDIS_TEST_DB = 9

// connection with rDNS that craft_hostid resolves to a domain hostid
const makeConn = ({
  ip = '1.2.3.4',
  host = 'mail.example.com',
  relaying = false,
  is_private = false,
} = {}) => {
  const c = makeConnection({
    ip,
    mailFrom: 'sender@remote.example',
    relaying,
  })
  c.remote.host = host
  c.remote.is_private = is_private
  c.results.add({ name: 'fcrdns' }, { pass: 'fcrdns' })
  c.results.add({ name: 'fcrdns' }, { ptr_names: [host] })
  return c
}

let plugin
let sharedDb // one real haraka-plugin-redis client, reused across tests

const _set_up = async () => {
  await tlds.ready // @haraka/tld loads its PSL asynchronously

  plugin = makePlugin('greylist', { register: false })
  plugin.config.root_path = path.resolve(import.meta.dirname, '../config')
  plugin.register()

  if (!sharedDb) {
    plugin.cfg.redis = {
      ...plugin.cfg.redis,
      database: REDIS_TEST_DB,
    }
    await new Promise((res) =>
      plugin.init_redis_plugin(() => res(), { notes: {} }),
    )
    sharedDb = plugin.db
  } else {
    plugin.db = sharedDb
  }
  await sharedDb.flushDb()

  plugin.whitelist = {
    mail: { 'josef@example.com': true, 'example.org': true },
    rcpt: { 'josef@example.net': true },
    ip: [
      ipaddr.parseCIDR('123.123.123.234/32'),
      ipaddr.parseCIDR('2a02:8204:d600:8060:7920:4040:20ee:9680/128'),
      ipaddr.parseCIDR('123.210.123.234/27'),
      ipaddr.parseCIDR('2a02:8204:d600:8060:7920:eeee::/96'),
    ],
  }
  plugin.list = { dyndom: ['sgvps.net'] }
}

describe('greylist', () => {
  beforeEach(_set_up)
  after(async () => {
    if (sharedDb) await sharedDb.quit()
  })

  describe('list membership', () => {
    it('addr_in_list matches exact envelope/rcpt entries', () => {
      assert.ok(plugin.addr_in_list('mail', 'josef@example.com'))
      assert.ok(plugin.addr_in_list('rcpt', 'josef@example.net'))
    })

    it('addr_in_list falls back to the domain part', () => {
      assert.ok(plugin.addr_in_list('mail', 'anyone@example.org'))
    })

    it('addr_in_list is false for unknown / undefined list', () => {
      assert.equal(plugin.addr_in_list('mail', 'nope@nowhere.com'), false)
      assert.equal(plugin.addr_in_list('bogus', 'a@b.com'), false)
    })

    it('ip_in_list matches singles and CIDR ranges', () => {
      assert.ok(plugin.ip_in_list('123.123.123.234'))
      assert.ok(plugin.ip_in_list('123.210.123.234'))
      assert.ok(plugin.ip_in_list('2a02:8204:d600:8060:7920:4040:20ee:9680'))
      assert.ok(plugin.ip_in_list('2a02:8204:d600:8060:7920:eeee::ff00'))
      assert.equal(plugin.ip_in_list('8.8.8.8'), false)
    })

    it('domain_in_list matches suffixes only', () => {
      assert.ok(plugin.domain_in_list('dyndom', 'sgvps.net'))
      assert.ok(plugin.domain_in_list('dyndom', 'test.mail.sgvps.net'))
      assert.equal(plugin.domain_in_list('dyndom', 'example.com'), false)
      assert.equal(plugin.domain_in_list('missing', 'x.com'), false)
    })

    it('domain_in_list requires a label boundary', () => {
      assert.equal(plugin.domain_in_list('dyndom', 'evilsgvps.net'), false)
      assert.equal(plugin.domain_in_list('dyndom', 'mail.evilsgvps.net'), false)
    })

    it('domain_in_list does not match a longer entry', () => {
      plugin.list.dyndom = ['xsgvps.net']
      assert.equal(plugin.domain_in_list('dyndom', 'sgvps.net'), false)
    })

    it('domain_in_list is case insensitive', () => {
      assert.ok(plugin.domain_in_list('dyndom', 'Mail.SGVPS.net'))
    })

    it('check_rdns_for_special_cases flags dynamic domains', () => {
      const r = plugin.check_rdns_for_special_cases('test.sgvps.net')
      assert.equal(r.type, 'dynamic')
      assert.equal(plugin.check_rdns_for_special_cases('mail.x.com'), false)
    })
  })

  describe('key crafting', () => {
    it('craft_hostid returns the static domain for good rDNS', () => {
      assert.equal(plugin.craft_hostid(makeConn()), 'example.com')
    })

    it('craft_hostid falls back to IP without FcrDNS pass', () => {
      const c = makeConnection({ withTxn: true })
      c.remote.ip = '9.9.9.9'
      c.remote.host = 'mail.example.com'
      assert.equal(plugin.craft_hostid(c), '9.9.9.9')
    })

    it('craft_hostid is null without transaction/remote', () => {
      assert.equal(plugin.craft_hostid({}), null)
    })

    it('craft_grey_key / craft_white_key embed the hostid', () => {
      const c = makeConn()
      assert.equal(
        plugin.craft_grey_key(c, 'a@b.com', 'c@d.com'),
        'grey:example.com:a@b.com:c@d.com',
      )
      assert.equal(plugin.craft_grey_key(c, false), 'grey:example.com:<>')
      assert.equal(plugin.craft_white_key(c), 'white:example.com')
    })

    it('craft_white_key is null without a hostid', () => {
      assert.equal(plugin.craft_white_key({}), null)
    })

    it('craft_grey_key disambiguates tuples whose components contain the delimiter', () => {
      // Two distinct (from, to) pairs that collide under naked ':' join:
      //   ('a@x.com:b', 'c@y.com') → grey:HID:a@x.com:b:c@y.com
      //   ('a@x.com',   'b:c@y.com') → grey:HID:a@x.com:b:c@y.com
      // The ':b' bleeds across the from/to boundary.
      const c = makeConn()
      const k1 = plugin.craft_grey_key(c, 'a@x.com:b', 'c@y.com')
      const k2 = plugin.craft_grey_key(c, 'a@x.com', 'b:c@y.com')
      assert.notEqual(k1, k2, `keys must not collide; got '${k1}' === '${k2}'`)
    })
  })

  describe('load_config_lists tolerates missing sections', () => {
    it('does not throw when whitelist sections are absent from cfg', () => {
      // Simulate a minimal/partial config (e.g. a fresh install or a
      // partial reload) where the documented sections aren't all present.
      plugin.cfg = {}
      assert.doesNotThrow(() => plugin.load_config_lists())
      // Each whitelist key should still be initialised to an empty container
      // so downstream code can iterate safely.
      assert.deepEqual(plugin.whitelist.mail, {})
      assert.deepEqual(plugin.whitelist.rcpt, {})
      assert.deepEqual(plugin.whitelist.ip, [])
      assert.deepEqual(plugin.list.dyndom, [])
    })
  })

  describe('skip logic', () => {
    it('should_skip_check: true with no transaction', () => {
      assert.equal(plugin.should_skip_check({}), true)
    })

    it('should_skip_check: relaying and private IP skip', () => {
      assert.equal(plugin.should_skip_check(makeConn({ relaying: true })), true)
      assert.equal(
        plugin.should_skip_check(makeConn({ is_private: true })),
        true,
      )
    })

    it('should_skip_check: honors config-whitelist / requested marks', () => {
      const c = makeConn()
      c.transaction.results.add(plugin, { skip: 'config-whitelist(ip)' })
      assert.equal(plugin.should_skip_check(c), true)

      const c2 = makeConn()
      c2.transaction.results.add(plugin, { skip: 'requested(dnswl)' })
      assert.equal(plugin.should_skip_check(c2), true)
    })

    it('should_skip_check: false for an ordinary host', () => {
      assert.equal(plugin.should_skip_check(makeConn()), false)
    })

    it('reverse_ip reverses IPv4 octets and IPv6 nibbles', () => {
      assert.equal(plugin.reverse_ip('1.2.3.4'), '4.3.2.1')
      assert.equal(plugin.reverse_ip('::ffff:1.2.3.4'), '4.3.2.1')
      assert.equal(
        plugin.reverse_ip('2001:db8::1'),
        '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2',
      )
    })

    it('process_skip_rules skips a host dnswl.org trusts', async () => {
      dnsAnswers.set('4.3.2.1.list.dnswl.org', ['127.0.5.2'])
      assert.equal(await plugin.process_skip_rules(makeConn()), 'dnswl.org')
    })

    it('process_skip_rules ignores a dnswl.org entry without trust', async () => {
      dnsAnswers.set('4.3.2.1.list.dnswl.org', ['127.0.5.0'])
      assert.equal(await plugin.process_skip_rules(makeConn()), '')
    })

    it('process_skip_rules ignores a dnswl.org refusal', async () => {
      dnsAnswers.set('4.3.2.1.list.dnswl.org', ['127.0.0.255'])
      assert.equal(await plugin.process_skip_rules(makeConn()), '')
    })

    it('process_skip_rules checks mailspike only when enabled', async () => {
      const saved = plugin.cfg.skip.mailspikewl
      dnsAnswers.set('4.3.2.1.wl.mailspike.net', ['127.0.0.18'])
      try {
        plugin.cfg.skip.mailspikewl = false
        assert.equal(await plugin.process_skip_rules(makeConn()), '')

        plugin.cfg.skip.mailspikewl = true
        assert.equal(await plugin.process_skip_rules(makeConn()), 'mailspike')
        dnsAnswers.set('4.3.2.1.wl.mailspike.net', ['127.0.0.16'])
        assert.equal(await plugin.process_skip_rules(makeConn()), '')
      } finally {
        plugin.cfg.skip.mailspikewl = saved
      }
    })

    it('process_skip_rules looks nothing up when both are off', async () => {
      const saved = { ...plugin.cfg.skip }
      dnsAnswers.set('4.3.2.1.list.dnswl.org', ['127.0.5.3'])
      plugin.cfg.skip.dnswlorg = false
      plugin.cfg.skip.mailspikewl = false
      try {
        assert.equal(await plugin.process_skip_rules(makeConn()), '')
        assert.equal(net_utils.getDnsResolver().resolve4.mock.callCount(), 0)
      } finally {
        Object.assign(plugin.cfg.skip, saved)
      }
    })

    it('was_whitelisted_in_session reflects a prior pass', () => {
      const c = makeConn()
      assert.equal(plugin.was_whitelisted_in_session(c), false)
      c.transaction.results.add(plugin, { pass: 'whitelisted' })
      assert.equal(plugin.was_whitelisted_in_session(c), true)
    })
  })

  describe('hook_mail', () => {
    const run = (conn, from) =>
      new Promise((res) =>
        plugin.hook_mail((...a) => res(a), conn, [{ address: from }]),
      )

    it('whitelists a configured IP', async () => {
      const c = makeConn({ ip: '123.123.123.234' })
      assert.deepEqual(await run(c, 'x@y.com'), [])
      assert.ok(c.transaction.results.has(plugin, 'skip', /ip/))
    })

    it('whitelists a configured envelope', async () => {
      const c = makeConn()
      await run(c, 'josef@example.com')
      assert.ok(c.transaction.results.has(plugin, 'skip', /envelope/))
    })

    it('records a requested skip when a skip rule matches', async () => {
      dnsAnswers.set('4.3.2.1.list.dnswl.org', ['127.0.5.3'])
      const c = makeConn()
      assert.deepEqual(await run(c, 'x@y.com'), [])
      assert.ok(
        c.transaction.results.has(plugin, 'skip', 'requested(dnswl.org)'),
      )
    })

    it('passes through with no whitelist match', async () => {
      const c = makeConn()
      assert.deepEqual(await run(c, 'x@y.com'), [])
      assert.equal(c.transaction.results.has(plugin, 'skip', /./), false)
    })

    it('calls next() with no transaction', async () => {
      assert.deepEqual(await run({}, 'x@y.com'), [])
    })
  })

  describe('invoke_outcome_cb', () => {
    it('whitelisted -> bare next()', () => {
      let args = 'unset'
      plugin.invoke_outcome_cb((...a) => (args = a), true)
      assert.deepEqual(args, [])
    })

    it('not whitelisted -> DENYSOFT with config text', () => {
      let args
      plugin.invoke_outcome_cb((...a) => (args = a), false)
      assert.equal(args[0], constants.DENYSOFT)
      assert.ok(args[1])
    })
  })

  describe('redis-backed helpers', () => {
    const has = async (key) =>
      Object.keys(await plugin.db.hGetAll(key)).length > 0

    it('db_lookup grooms numeric fields', async () => {
      await plugin.db.hSet('k', {
        created: '100',
        tried: '3',
        x: 'str',
      })
      const rec = await plugin.db_lookup('k')
      assert.equal(rec.created, 100)
      assert.equal(rec.tried, 3)
      assert.equal(rec.x, 'str')
    })

    it('db_lookup returns null for a missing key', async () => {
      assert.equal(await plugin.db_lookup('absent'), null)
    })

    it('db_lookup rethrows redis errors', async () => {
      // fault injection: make one HGETALL on the real client reject
      const orig = plugin.db.hGetAll
      plugin.db.hGetAll = async () => {
        throw new Error('redis down')
      }
      try {
        await assert.rejects(() => plugin.db_lookup('k'), /redis down/)
      } finally {
        plugin.db.hGetAll = orig
      }
    })

    it('update_grey creates a record and returns it', async () => {
      const rec = await plugin.update_grey('grey:1', true)
      assert.equal(rec.tried, 1)
      assert.equal(rec.lifetime, plugin.cfg.period.grey)
      assert.ok(await has('grey:1'))
    })

    it('update_grey on existing record returns false & bumps tried', async () => {
      await plugin.db.hSet('grey:2', { tried: '1' })
      assert.equal(await plugin.update_grey('grey:2', false), false)
      assert.equal(Number((await plugin.db.hGetAll('grey:2')).tried), 2)
    })

    it('promote_to_white writes a white record', async () => {
      const c = makeConn()
      const res = await plugin.promote_to_white(c, {
        created: 1,
        tried: 4,
      })
      assert.equal(res.first_connect, 1)
      assert.equal(res.tried_when_greylisted, 4)
      assert.ok(await has('white:example.com'))
    })

    it('promote_to_white writes nothing without a hostid', async () => {
      assert.equal(
        await plugin.promote_to_white({}, { created: 1, tried: 4 }),
        undefined,
      )
      assert.ok(!(await has('white:null')))
    })

    it('check_and_update_white: false when no record', async () => {
      assert.equal(await plugin.check_and_update_white(makeConn()), false)
    })

    it('check_and_update_white: false without a hostid', async () => {
      await plugin.db.hSet('white:null', {
        updated: String(Math.round(Date.now() / 1000)),
        lifetime: '3024000',
      })
      assert.equal(await plugin.check_and_update_white({}), false)
    })

    it('check_and_update_white: race condition throws', async () => {
      await plugin.db.hSet('white:example.com', {
        updated: '1',
        lifetime: '1',
      })
      await assert.rejects(
        () => plugin.check_and_update_white(makeConn()),
        /drunkard/,
      )
    })

    it('check_and_update_white: fresh record is updated', async () => {
      const now = Math.round(Date.now() / 1000)
      await plugin.db.hSet('white:example.com', {
        updated: String(now),
        lifetime: '3024000',
      })
      const res = await plugin.check_and_update_white(makeConn())
      assert.equal(res.lifetime, 3024000)
      assert.equal(
        Number((await plugin.db.hGetAll('white:example.com')).tried),
        1,
      )
    })
  })

  describe('process_tuple', () => {
    it('returns undefined without a hostid', async () => {
      assert.equal(
        await plugin.process_tuple({}, 's@a.com', 'r@b.com'),
        undefined,
      )
    })

    it('greylists a never-seen tuple (throws notanerror)', async () => {
      await assert.rejects(
        () => plugin.process_tuple(makeConn(), 's@a.com', 'r@b.com'),
        (e) => e.notanerror === true && e.record.tried === 1,
      )
    })

    it('promotes a tuple that survived the black period', async () => {
      const c = makeConn()
      const key = plugin.craft_grey_key(c, 's@a.com', 'r@b.com')
      const created = Math.round(Date.now() / 1000) - 1000 // > black (850)
      await plugin.db.hSet(key, {
        created: String(created),
        updated: String(created),
        lifetime: '90000',
        tried: '2',
      })
      const res = await plugin.process_tuple(c, 's@a.com', 'r@b.com')
      assert.equal(res.tried_when_greylisted, 2)
    })
  })

  describe('hook_rcpt_ok', () => {
    const run = (conn, rcpt = 'rcpt@dest.example') =>
      new Promise((res) =>
        plugin.hook_rcpt_ok((...a) => res(a), conn, { address: rcpt }),
      )

    it('skips when should_skip_check is true', async () => {
      assert.deepEqual(await run(makeConn({ relaying: true })), [])
    })

    it('passes a config-whitelisted recipient', async () => {
      const c = makeConn()
      assert.deepEqual(await run(c, 'josef@example.net'), [])
      assert.ok(c.transaction.results.has(plugin, 'skip', /recipient/))
    })

    it('greylists a new sender (DENYSOFT)', async () => {
      const args = await run(makeConn())
      assert.equal(args[0], constants.DENYSOFT)
    })

    it('lets a pre-whitelisted host straight through', async () => {
      const c = makeConn()
      const now = Math.round(Date.now() / 1000)
      await plugin.db.hSet('white:example.com', {
        updated: String(now),
        lifetime: '3024000',
      })
      assert.deepEqual(await run(c), [])
      assert.ok(c.transaction.results.has(plugin, 'pass', 'whitelisted'))
    })

    it('promotes a tuple past the black period', async () => {
      const c = makeConn()
      const key = plugin.craft_grey_key(
        c,
        c.transaction.mail_from.address,
        'rcpt@dest.example',
      )
      const created = Math.round(Date.now() / 1000) - 1000
      await plugin.db.hSet(key, {
        created: String(created),
        updated: String(created),
        lifetime: '90000',
        tried: '2',
      })
      assert.deepEqual(await run(c), [])
      assert.deepEqual(c.transaction.results.get(plugin).pass, ['whitelisted'])
    })

    it('DENYSOFTs on backend failure', async () => {
      const c = makeConn()
      // fault injection: the white-key lookup fails mid-flow
      const orig = plugin.db.hGetAll
      plugin.db.hGetAll = async () => {
        throw new Error('redis down')
      }
      try {
        const args = await run(c)
        assert.equal(args[0], constants.DENYSOFT)
      } finally {
        plugin.db.hGetAll = orig
      }
    })
  })
})
