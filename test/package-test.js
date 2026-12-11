import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'

const require = createRequire(import.meta.url)

describe('package entry', () => {
  it('import() exposes the plugin', async () => {
    const plugin = await import('haraka-plugin-greylist')
    assert.equal(typeof plugin.register, 'function')
    assert.equal(typeof plugin.hook_rcpt_ok, 'function')
    assert.equal(typeof plugin.craft_grey_key, 'function')
  })

  it('require() returns the same module, as plugin loaders do', async () => {
    const plugin = require('haraka-plugin-greylist')
    const esm = await import('haraka-plugin-greylist')
    assert.equal(plugin.hook_rcpt_ok, esm.hook_rcpt_ok)
  })

  it('rejects deep imports', async () => {
    await assert.rejects(import('haraka-plugin-greylist/config/greylist.ini'), {
      code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    })
  })
})
