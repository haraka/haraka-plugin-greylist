// Greylisting plugin for Haraka

import net from 'node:net'
import util from 'node:util'

import DSN from '@haraka/dsn'
import { Address } from '@haraka/email-address'
import * as net_utils from '@haraka/net-utils'
import * as tlds from '@haraka/tld'
import ipaddr from 'ipaddr.js'

// - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
export function register() {
  this.inherits('haraka-plugin-redis')

  this.load_config()

  this.register_hook('init_master', 'init_redis_plugin')
  this.register_hook('init_child', 'init_redis_plugin')
}

// - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
export function load_config() {
  this.cfg = this.config.get(
    'greylist.ini',
    {
      booleans: ['+skip.dnswlorg', '-skip.mailspikewl'],
    },
    () => {
      this.load_config()
    },
  )

  this.merge_redis_ini()
  this.load_config_lists()
}

export function load_config_lists() {
  this.whitelist = {}
  this.list = {}

  const load_list = (type, file_name) => {
    this.whitelist[type] = {}

    // A partial/freshly-installed cfg may not have this section at all.
    const list = Object.keys(this.cfg[file_name] || {})

    // toLower when loading spends a fraction of a second at load time
    // to save millions of seconds during run time.
    for (const element of list) {
      this.whitelist[type][element.toLowerCase()] = true
    }
    this.logdebug(
      `whitelist {${type}} loaded from ${file_name} with ${list.length} entries`,
    )
  }

  const load_ip_list = (type, file_name) => {
    this.whitelist[type] = []

    const list = Object.keys(this.cfg[file_name] || {})

    for (const element of list) {
      try {
        let addr = element
        if (addr.match(/\/\d+$/)) {
          addr = ipaddr.parseCIDR(addr)
        } else {
          addr = ipaddr.parseCIDR(`${addr}${net.isIPv6(addr) ? '/128' : '/32'}`)
        }

        this.whitelist[type].push(addr)
      } catch (ignore) {}
    }

    this.logdebug(
      `whitelist {${type}} loaded from ${file_name} with ${this.whitelist[type].length} entries`,
    )
  }

  const load_config_list = (type, file_name) => {
    this.list[type] = Object.keys(this.cfg[file_name] || {})

    this.logdebug(
      `list {${type}} loaded from ${file_name} with ${this.list[type].length} entries`,
    )
  }

  load_list('mail', 'envelope_whitelist')
  load_list('rcpt', 'recipient_whitelist')
  load_ip_list('ip', 'ip_whitelist')

  load_config_list('dyndom', 'special_dynamic_domains')
}

// - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
export function shutdown() {
  if (this.db) this.db.quit()
}

// - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

// We check for IP and envelope whitelist
export function hook_mail(next, connection, params) {
  if (!connection.transaction) return next()

  const mail_from = params[0]

  // whitelist checks
  if (this.ip_in_list(connection.remote.ip)) {
    this.loginfo(connection, 'Connecting IP was whitelisted via config')
    connection.transaction.results.add(this, { skip: 'config-whitelist(ip)' })
  } else if (this.addr_in_list('mail', mail_from.address.toLowerCase())) {
    this.loginfo(connection, 'Envelope was whitelisted via config')
    connection.transaction.results.add(this, {
      skip: 'config-whitelist(envelope)',
    })
  } else {
    this.process_skip_rules(connection)
      .catch((err) => {
        connection.logerror(this, `skip rules: ${err.message}`)
        return ''
      })
      .then((why_skip) => {
        if (why_skip && connection.transaction) {
          this.loginfo(
            connection,
            `Requested to skip the GL because skip rule matched: ${why_skip}`,
          )
          connection.transaction.results.add(this, {
            skip: `requested(${why_skip})`,
          })
        }
        next()
      })
    return
  }

  next()
}

//
export async function hook_rcpt_ok(next, connection, rcpt) {
  if (this.should_skip_check(connection)) return next()
  if (this.was_whitelisted_in_session(connection)) {
    this.logdebug(connection, 'host already whitelisted in this session')
    return next()
  }

  const ctr = connection.transaction.results

  // check rcpt in whitelist (email & domain)
  if (this.addr_in_list('rcpt', rcpt.address.toLowerCase())) {
    this.loginfo(connection, 'RCPT was whitelisted via config')
    ctr.add(this, { skip: 'config-whitelist(recipient)' })
    return next()
  }

  try {
    const white_rec = await this.check_and_update_white(connection)

    if (white_rec) {
      this.logdebug(connection, 'host in WHITE zone')
      ctr.add(this, { pass: 'whitelisted' })
      ctr.push(this, { stats: { rcpt: white_rec }, stage: 'rcpt' })
      return next()
    }

    try {
      const white_promo_rec = await this.process_tuple(
        connection,
        connection.transaction.mail_from.address,
        rcpt.address,
      )

      if (!white_promo_rec) {
        ctr.add(this, {
          fail: 'greylisted',
          stage: 'rcpt',
        })
        this.invoke_outcome_cb(next, false)
      } else {
        this.loginfo(connection, 'host has been promoted to WHITE zone')
        ctr.add(this, {
          pass: 'whitelisted',
          stats: white_promo_rec,
          stage: 'rcpt',
        })
        this.invoke_outcome_cb(next, true)
      }
    } catch (err2) {
      if (err2 instanceof Error && err2.notanerror) {
        this.logdebug(connection, 'host in GREY zone')

        ctr.add(this, {
          fail: 'greylisted',
        })
        ctr.push(this, {
          stats: {
            rcpt: err2.record,
          },
          stage: 'rcpt',
        })

        return this.invoke_outcome_cb(next, false)
      }

      throw err2
    }
  } catch (err) {
    this.logerror(connection, `Got error: ${util.inspect(err)}`)
    return next(
      DENYSOFT,
      DSN.sec_unspecified(
        'Backend failure. Please, retry later or contact our support.',
      ),
    )
  }
}

// - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

// Main GL engine that accepts tuple and returns matched record or a rejection.
export async function process_tuple(connection, sender, rcpt) {
  const key = this.craft_grey_key(connection, sender, rcpt)
  if (!key) return

  const record = await this.db_lookup(key)

  this.logdebug(connection, `got record: ${util.inspect(record)}`)

  // { created: TS, updated: TS, lifetime: TTL, tried: Integer }
  const now = Date.now() / 1000

  if (
    record &&
    record.created + this.cfg.period.black < now &&
    record.created + record.lifetime >= now
  ) {
    // Host passed greylisting
    return await this.promote_to_white(connection, record)
  }

  const created_record = await this.update_grey(key, !record)
  const err = new Error('in black zone')
  err.record = created_record || record
  err.notanerror = true
  throw err
}

// Checks if host is _white_. Updates stats if so.
export async function check_and_update_white(connection) {
  const key = this.craft_white_key(connection)
  if (!key) return false

  const record = await this.db_lookup(key)

  if (record) {
    if (record.updated + record.lifetime - 2 < Date.now() / 1000) {
      // race "prevention".
      this.logerror(connection, 'Mischief! Race condition triggered.')
      throw new Error('drunkard')
    }

    await this.update_white_record(key, record)
    return record
  }

  return false
}

/**
 * @param {(code?: number, msg?: unknown) => void} next
 * @param {boolean} is_whitelisted
 */
export function invoke_outcome_cb(next, is_whitelisted) {
  if (is_whitelisted) return next()

  next(DENYSOFT, DSN.sec_unauthorized(this.cfg.main.text || '', '451'))
}

/**
 * @param {any} connection
 * @returns {boolean} greylisting does not apply to this transaction
 */
export function should_skip_check(connection) {
  if (!connection.transaction) return true

  const ctr = connection.transaction.results

  if (connection.relaying) {
    this.logdebug(connection, 'skipping GL for relaying host')
    ctr.add(this, {
      skip: 'relaying',
    })
    return true
  }

  if (connection.remote?.is_private) {
    connection.logdebug(this, `skipping private IP: ${connection.remote.ip}`)
    ctr.add(this, {
      skip: 'private-ip',
    })
    return true
  }

  if (ctr) {
    if (ctr.has(this, 'skip', /^config-whitelist/)) {
      this.loginfo(connection, 'skipping GL for host whitelisted in config')
      return true
    }
    if (ctr.has(this, 'skip', /^requested/)) {
      this.loginfo(connection, 'skipping GL because was asked to previously')
      return true
    }
  }

  return false
}

/**
 * @param {any} connection
 * @returns {boolean}
 */
export function was_whitelisted_in_session(connection) {
  if (!connection?.transaction?.results) return false
  return connection.transaction.results.has(this, 'pass', 'whitelisted')
}

// dnswl.org trust level is the 4th octet of 127.0.x.y: 1 low, 2 medium, 3 high
const DNSWL_TRUSTED = /^127\.0\.\d{1,3}\.[123]$/
// mailspike reputation H2 to H5
const MAILSPIKE_TRUSTED = /^127\.0\.0\.(1[7-9]|20)$/

/**
 * The DNS list query name for ip: reversed octets, or reversed nibbles for IPv6.
 * @param {string} ip
 * @returns {string}
 */
export function reverse_ip(ip) {
  const addr = ipaddr.process(ip)
  if (addr.kind() === 'ipv4') return addr.toByteArray().reverse().join('.')
  return addr
    .toByteArray()
    .flatMap((b) => [b >> 4, b & 15])
    .map((n) => n.toString(16))
    .reverse()
    .join('.')
}

/**
 * @param {string} ip
 * @param {string} zone
 * @param {RegExp} trusted
 * @returns {Promise<boolean>} ip is listed in zone with a trusted answer
 */
export async function listed(ip, zone, trusted) {
  try {
    const answers = await net_utils
      .getDnsResolver()
      .resolve4(`${reverse_ip(ip)}.${zone}`)
    return answers.some((a) => trusted.test(a))
  } catch {
    // NXDOMAIN (unlisted) and lookup failures both leave greylisting on
    return false
  }
}

/**
 * @param {any} connection
 * @returns {Promise<string>} the matched skip rule, or '' when none matched
 */
export async function process_skip_rules(connection) {
  const skip_cfg = this.cfg.skip
  const ip = connection.remote.ip
  if (!skip_cfg || !net.isIP(ip)) return ''

  const [dnswl, mailspike] = await Promise.all([
    skip_cfg.dnswlorg && this.listed(ip, 'list.dnswl.org', DNSWL_TRUSTED),
    skip_cfg.mailspikewl &&
      this.listed(ip, 'wl.mailspike.net', MAILSPIKE_TRUSTED),
  ])
  if (dnswl) return 'dnswl.org'
  if (mailspike) return 'mailspike'
  return ''
}

// - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

// Escape components before joining with ':' so that distinct tuples
// cannot alias to the same Redis key. We escape '%' first (the escape
// char) and then ':' (the delimiter); decoding is unambiguous.
// Most addresses pass through unchanged — only ':' and '%' get rewritten,
// so keys remain greppable in Redis for ops debugging.
function encode_component(s) {
  return String(s).replace(/%/g, '%25').replace(/:/g, '%3a')
}

/**
 * Build the greylist DB key (originally, a "tuple").
 * @param {any} connection
 * @param {string | false} [from]
 * @param {string} [to] omit for a sender key
 * @returns {string | null} null when the connection has no hostid
 */
export function craft_grey_key(connection, from, to) {
  const crafted_host_id = this.craft_hostid(connection)
  if (!crafted_host_id) return null

  let key = `grey:${encode_component(crafted_host_id)}:${encode_component(from || '<>')}`
  if (to != undefined) {
    key += `:${encode_component(to || '<>')}`
  }
  return key
}

/**
 * @param {any} connection
 * @returns {string | null} null when the connection has no hostid
 */
export function craft_white_key(connection) {
  const crafted_host_id = this.craft_hostid(connection)
  if (!crafted_host_id) return null
  return `white:${encode_component(crafted_host_id)}`
}

/**
 * @param {any} connection
 * @returns {string | null} the rDNS-derived domain, else the remote IP
 */
export function craft_hostid(connection) {
  const { transaction, remote } = connection ?? {}
  if (!transaction || !remote) return null

  if (transaction.notes?.greylist?.hostid) {
    return transaction.notes.greylist.hostid // "caching"
  }

  const chsit = (value, reason) => {
    // cache the return value
    if (!value) this.logdebug(connection, `hostid set to IP: ${reason}`)

    transaction.results.add(this, {
      hostid_type: value ? 'domain' : 'ip',
      rdns: value || remote.ip,
      msg: reason,
    }) // !don't move me.

    value = value || remote.ip

    return ((transaction.notes.greylist =
      transaction.notes.greylist || {}).hostid = value)
  }

  // no rDNS . FIXME: use fcrdns results
  if (!remote.host || ['Unknown', 'DNSERROR'].includes(remote.host))
    return chsit(null, 'no rDNS info for this host')

  remote.host = remote.host.replace(/\.$/, '') // strip ending dot, just in case

  const fcrdns = connection.results.get('fcrdns')
  if (!fcrdns) {
    this.logwarn(connection, 'No FcrDNS plugin results, fix this.')
    return chsit(null, 'no FcrDNS plugin results')
  }

  if (!connection.results.has('fcrdns', 'pass', 'fcrdns'))
    // FcrDNS failed
    return chsit(null, 'FcrDNS failed')

  if (connection.results.get('fcrdns').ptr_names.length > 1)
    // multiple PTR returned
    return chsit(null, 'multiple PTR returned')

  if (connection.results.has('fcrdns', 'fail', /^is_generic/))
    // generic/dynamic rDNS record
    return chsit(null, 'rDNS is a generic record')

  if (connection.results.has('fcrdns', 'fail', /^valid_tld/))
    // invalid org domain in rDNS
    return chsit(null, 'invalid org domain in rDNS')

  // strip first label up until the tld boundary.
  const decoupled = tlds.split_hostname(remote.host, 3)
  const vardom = decoupled[0] // "variable" portion of domain
  const dom = decoupled[1] // "static" portion of domain

  // we check for special cases where rdns looks custom/static, but really is dynamic
  const special_case_info = this.check_rdns_for_special_cases(remote.host)
  if (special_case_info) return chsit(null, special_case_info.why)

  let stripped_dom = dom

  if (vardom) {
    // check for decimal IP in rDNS
    if (vardom.match(String(net_utils.ip_to_long(remote.ip))))
      return chsit(null, 'decimal IP')

    // craft the +hostid+
    const label = vardom.split('.').slice(1).join('.')
    if (label) stripped_dom = `${label}.${stripped_dom}`
  }

  return chsit(stripped_dom)
}

// - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

// Update or create _grey_ record
export async function update_grey(key, create) {
  const multi = this.db.multi()

  const ts_now = Math.round(Date.now() / 1000)
  let new_record

  if (create) {
    const lifetime = this.cfg.period.grey
    new_record = {
      created: ts_now,
      updated: ts_now,
      lifetime,
      tried: 1,
    }

    multi.hSet(key, new_record)
    multi.expire(key, lifetime)
  } else {
    multi.hIncrBy(key, 'tried', 1)
    multi.hSet(key, {
      updated: ts_now,
    })
  }

  try {
    await multi.exec()
    return create ? new_record : false
  } catch (err) {
    this.lognotice(`DB error: ${util.inspect(err)}`)
    err.what = 'db_error'
    throw err
  }
}

// Promote _grey_ record to _white_.
export async function promote_to_white(connection, grey_rec) {
  const ts_now = Math.round(Date.now() / 1000)
  const white_ttl = this.cfg.period.white

  // { first_connect: TS, whitelisted: TS, updated: TS, lifetime: TTL, tried: Integer, tried_when_greylisted: Integer }
  const white_rec = {
    first_connect: grey_rec.created,
    whitelisted: ts_now,
    updated: ts_now,
    lifetime: white_ttl,
    tried_when_greylisted: grey_rec.tried,
    tried: 1,
  }

  const white_key = this.craft_white_key(connection)
  if (!white_key) return

  try {
    await this.db.hSet(white_key, white_rec)
    await this.db.expire(white_key, white_ttl)
    return white_rec
  } catch (err) {
    this.lognotice(`DB error: ${util.inspect(err)}`)
    err.what = 'db_error'
    throw err
  }
}

// Update _white_ record
export async function update_white_record(key, record) {
  const multi = this.db.multi()
  const ts_now = Math.round(Date.now() / 1000)

  // { first_connect: TS, whitelisted: TS, updated: TS, lifetime: TTL, tried: Integer, tried_when_greylisted: Integer }
  multi.hIncrBy(key, 'tried', 1)
  multi.hSet(key, {
    updated: ts_now,
  })
  multi.expire(key, record.lifetime)

  try {
    const result = await multi.exec()
    return result
  } catch (err) {
    this.lognotice(`DB error: ${util.inspect(err)}`)
    err.what = 'db_error'
    throw err
  }
}

// - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

/**
 * @param {string} key
 * @returns {Promise<Record<string, any> | null>}
 */
export async function db_lookup(key) {
  const numVals = [
    'created',
    'updated',
    'lifetime',
    'tried',
    'first_connect',
    'whitelisted',
    'tried_when_greylisted',
  ]

  try {
    const result = await this.db.hGetAll(key)

    // node-redis v4 returns {} (not null) for a missing hash; the rest of
    // the engine relies on a falsy "no record" value.
    if (!result || Object.keys(result).length === 0) return null

    // groom known-to-be numeric values
    for (const kk of numVals) {
      if (result[kk] !== undefined) {
        result[kk] = Number(result[kk])
      }
    }
    return result
  } catch (err) {
    this.lognotice(`DB error: ${util.inspect(err)}`, key)
    throw err
  }
}

// - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
/**
 * @param {string} type list name: mail or rcpt
 * @param {string} address an email address or domain
 * @returns {boolean}
 */
export function addr_in_list(type, address) {
  if (!this.whitelist[type]) {
    this.logwarn(`List not defined: ${type}`)
    return false
  }

  if (this.whitelist[type][address]) {
    return true
  }

  try {
    const addr = new Address(address)
    return !!this.whitelist[type][addr.host]
  } catch (ignore) {
    return false
  }
}

/**
 * @param {string} ip
 * @returns {boolean}
 */
export function ip_in_list(ip) {
  const ipobj = ipaddr.parse(ip)

  const list = this.whitelist.ip

  for (const element of list) {
    try {
      if (ipobj.match(element)) {
        return true
      }
    } catch (ignore) {}
  }

  return false
}

/**
 * @param {string} list_name
 * @param {string} domain
 * @returns {boolean} domain is a list entry or a subdomain of one
 */
export function domain_in_list(list_name, domain) {
  const list = this.list[list_name]

  if (!list) {
    this.logwarn(`List not defined: ${list_name}`)
    return false
  }

  const lc_domain = domain.toLowerCase()
  for (const element of list) {
    const entry = element.toLowerCase()
    if (lc_domain === entry || lc_domain.endsWith(`.${entry}`)) return true
  }

  return false
}

/**
 * @param {string} domain
 * @returns {{ type: string, why: string } | false} the hostid should be the IP
 */
export function check_rdns_for_special_cases(domain) {
  // ptr for these is in fact dynamic
  if (this.domain_in_list('dyndom', domain))
    return {
      type: 'dynamic',
      why: 'rDNS considered dynamic: listed in dynamic.domains config list',
    }

  return false
}
