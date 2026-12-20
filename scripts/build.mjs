import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createHash } from 'node:crypto'
import { stripTypeScriptTypes } from 'node:module'

process.chdir(fileURLToPath(new URL('..', import.meta.url)))
const get = path => readFileSync(path, 'utf8')
const manifest = JSON.parse(get('vendor/botark/PROVENANCE.json'))
const roomParts = new Map()
for (const entry of manifest.files) {
  const input = get('vendor/botark/' + entry.path)
  const gitId = createHash('sha1').update('blob ' + Buffer.byteLength(input) + '\0').update(input).digest('hex')
  if (gitId !== entry.blob) throw Error('Source mismatch ' + entry.path)
  if (!entry.path.endsWith('.ts')) continue
  const out = resolve('build/botark', entry.path.replace(/\.ts$/, '.js'))
  mkdirSync(dirname(out), {recursive:true})
  const source = stripTypeScriptTypes(input, {mode:'transform'})
    .replace(/from ['"]@shared\/id['"]/g, "from '../../../shared/id.js'")
    .replace(/from (['"])(\.[^'"]+)\1/g, "from '$2.js'")
  writeFileSync(out, source)
  if (entry.path.includes('/rooms/') || entry.path === 'src/shared/id.ts') {
    roomParts.set(entry.path.split('/').pop(), source.replace(/^import .*$/gm,'').replace(/\bexport /g,''))
  }
}
const names = 'createId, freshRoomSession, classifyRoomReply, splitMentionSegments, mentions, requestedTool, isToolRequest, roomMarkdown, turnPrompt, stripFinalPrefix'
const rooms = ['id.ts','toolRequests.ts','model.ts'].map(key=>roomParts.get(key)).join('\n')
const facade = rooms + '\nexport { '+names+' }\n'
writeFileSync('build/rooms.mjs', facade)
if (existsSync('web/index.html') && existsSync('web/ui.js') && existsSync('web/style.css')) {
  const license = get('vendor/botark/LICENSE')
  const code = [rooms, get('research/choice.mjs').replace(/^export /gm,''), get('src/engine.mjs').replace(/^import .*$/gm,'').replace(/^export /gm,''),get('web/ui.js')].join('\n')
  const html = get('web/index.html')
    .replace('<!--BOTARK-->','<!--\n'+license+'-->\n')
    .replace('/*STYLE*/',()=>get('web/style.css'))
    .replace('/*APP*/',()=>"'use strict';\n(()=>{\n"+code.replace(/<\/script/gi,'<\\/script')+"\n})();")
  writeFileSync('build/Agent-Message-Lab.html',html)
}
console.log('BotArk ' + manifest.commit.slice(0,9) + ' · verified ' + manifest.files.length + ' upstream blobs')
