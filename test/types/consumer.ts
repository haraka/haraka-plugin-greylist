import * as greylist from 'haraka-plugin-greylist'

const listed: boolean = greylist.ip_in_list('192.0.2.1')
const in_domain: boolean = greylist.domain_in_list('dyndom', 'example.com')
const addr: boolean = greylist.addr_in_list('mail', 'user@example.com')
const grey_key: string | null = greylist.craft_grey_key(
  {},
  'a@example.com',
  'b@example.net',
)
const white_key: string | null = greylist.craft_white_key({})
const record: Promise<Record<string, any> | null> =
  greylist.db_lookup('grey:example.com')

const hooks: Array<(...args: any[]) => unknown> = [
  greylist.register,
  greylist.load_config,
  greylist.shutdown,
  greylist.hook_mail,
  greylist.hook_rcpt_ok,
]

// @ts-expect-error ip_in_list takes a string
greylist.ip_in_list(42)

export { listed, in_domain, addr, grey_key, white_key, record, hooks }
