import { jwtVerify, createRemoteJWKSet } from 'https://esm.sh/jose@5';

function getEnv(key) {
  try {
    if (typeof Netlify !== 'undefined' && Netlify.env) {
      const v = Netlify.env.get(key);
      if (v) return v;
    }
  } catch (_) {}
  try { return Deno.env.get(key); } catch (_) { return undefined; }
}

const NARA_KEY   = getEnv('NARA_KEY') || '';
const NARA_MODEL = 'mistral-medium-3-5';
const NARA_URL   = 'https://router.bynara.id/v1/chat/completions';

const TAVILY_KEY    = getEnv('TAVILY_KEY') || '';
const MICROLINK_KEY = getEnv('MICROLINK_KEY') || '';

const FIREBASE_PROJECT_ID = 'anom-ai-b80ef';
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const jwks = createRemoteJWKSet(new URL(JWKS_URL));

const ALLOWED_ORIGIN = getEnv('ALLOWED_ORIGIN') || '*';

const CORS = {
  'Access-Control-Allow-Origin': ALLOWED_ORIGIN,
  'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type,Authorization'
};
const SSE_HEADERS = {
  'Content-Type': 'text/event-stream; charset=utf-8',
  'Cache-Control': 'no-cache, no-transform',
  'X-Accel-Buffering': 'no',
  ...CORS
};

const enc = new TextEncoder();
function sse(obj) { return enc.encode(`data: ${JSON.stringify(obj)}\n\n`); }

async function verifyCaller(authHeader) {
  if (!authHeader || !authHeader.toLowerCase().startsWith('bearer ')) return null;
  const idToken = authHeader.slice(7).trim();
  if (!idToken) return null;
  try {
    const { payload } = await jwtVerify(idToken, jwks, {
      issuer: `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`,
      audience: FIREBASE_PROJECT_ID
    });
    if (!payload.email) return null;
    return payload.email;
  } catch (e) {
    return null;
  }
}

const RATE_LIMIT_MAX = 30;
const RATE_LIMIT_WINDOW = 5 * 60 * 1000;
async function checkRateLimit(email) {
  try {
    const { getStore } = await import('https://esm.sh/@netlify/blobs@8');
    const store = getStore('anom-ratelimit');
    const key = 'rl_' + email;
    const now = Date.now();
    let hits = [];
    try {
      const raw = await store.get(key);
      if (raw) hits = JSON.parse(raw);
    } catch (_) {}
    hits = hits.filter(t => now - t < RATE_LIMIT_WINDOW);
    if (hits.length >= RATE_LIMIT_MAX) return false;
    hits.push(now);
    await store.set(key, JSON.stringify(hits));
    return true;
  } catch (e) {
    return true;
  }
}

function buildMsgs(messages, sysPrompt) {
  const out = [];
  if (sysPrompt) out.push({ role: 'system', content: sysPrompt });
  for (const m of messages) {
    if (m.role === 'system') continue;
    const role = m.role === 'assistant' ? 'assistant' : 'user';
    if (Array.isArray(m.content)) {
      const parts = m.content.map(b => {
        if (b.type === 'text') return { type: 'text', text: b.text || '' };
        if (b.type === 'image_url') return b;
        return null;
      }).filter(Boolean);
      if (parts.length) out.push({ role, content: parts });
    } else {
      const t = typeof m.content === 'string' ? m.content : '';
      if (t.trim()) out.push({ role, content: t });
    }
  }
  return out;
}

function processImage(txt) {
  const m = txt.match(/GENERATE_IMAGE:\s*([^\n<`]+)/i);
  if (m) {
    const url = `https://image.pollinations.ai/prompt/${encodeURIComponent(m[1].trim())}?width=1024&height=1024&nologo=true&seed=${Math.floor(Math.random()*99999)}&enhance=true&model=flux`;
    return txt.replace(/GENERATE_IMAGE:\s*[^\n<`]+/i, `GENERATED_IMG:${url}`);
  }
  const s = txt.match(/SEARCH_IMAGE:\s*([^\n<`]+)/i);
  if (s) {
    const url = `https://image.pollinations.ai/prompt/${encodeURIComponent(s[1].trim())}?width=1024&height=1024&nologo=true&seed=${Math.floor(Math.random()*99999)}&model=flux`;
    return txt.replace(/SEARCH_IMAGE:\s*[^\n<`]+/i, `GENERATED_IMG:${url}`);
  }
  return txt;
}

function extractImgDesc(msg) {
  const lower = msg.toLowerCase();
  const prefixes = ['wygeneruj obraz ','wygeneruj zdjęcie ','wygeneruj obrazek ','narysuj mi ','narysuj ','generate an image of ','generate image of ','generate a picture of ','draw me a ','draw a ','create an image of ','create image of ','wygeneruj mi ','wygeneruj '];
  for (const p of prefixes) { const i = lower.indexOf(p); if (i >= 0) return msg.slice(i + p.length).trim(); }
  return msg.trim();
}

const IMG_KWS  = ['wygeneruj obraz','wygeneruj zdj','wygeneruj obrazek','stwórz obraz','narysuj mi','narysuj ','generate image','generate an image','generate a picture','draw me','draw a ','create image','create an image','wygeneruj mi obrazek'];
const CODE_KWS = /\b(kod|code|plugin|script|skrypt|aplikacja|app|html|javascript|python|java|typescript|website|strona|gra|game|bot|program|funkcj)\b/i;

const MAX_TOOL_ROUNDS   = 2;
const MODEL_CALL_TIMEOUT_MS = 7000;
const TOOL_EXEC_TIMEOUT_MS  = 5000;
const TOOL_LOOP_HARD_BUDGET_MS = 20000;

const BLOCKED_HOSTS = new Set(['localhost', '127.0.0.1', '0.0.0.0', '169.254.169.254', '::1']);
function isUrlSafe(raw) {
  let u;
  try { u = new URL(raw); } catch (_) { return false; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
  const h = u.hostname.toLowerCase();
  if (BLOCKED_HOSTS.has(h)) return false;
  if (/^10\./.test(h)) return false;
  if (/^192\.168\./.test(h)) return false;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(h)) return false;
  if (/^169\.254\./.test(h)) return false;
  if (h.endsWith('.local')) return false;
  return true;
}

function htmlToText(html) {
  let t = html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|li|h1|h2|h3|h4|h5|h6|tr)>/gi, '\n')
    .replace(/<[^>]+>/g, ' ');
  t = t
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
  t = t.replace(/[ \t]+/g, ' ').replace(/\n{3,}/g, '\n\n').trim();
  return t;
}

async function tavilySearch(query, includeImages) {
  const res = await fetch('https://api.tavily.com/search', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      api_key: TAVILY_KEY,
      query,
      search_depth: 'advanced',
      include_answer: true,
      include_images: !!includeImages,
      max_results: 6
    }),
    signal: AbortSignal.timeout(TOOL_EXEC_TIMEOUT_MS)
  });
  if (!res.ok) throw new Error('Search provider error ' + res.status);
  const json = await res.json();
  return {
    answer: json.answer || null,
    results: (json.results || []).map(r => ({
      title: r.title,
      url: r.url,
      content: (r.content || '').slice(0, 1200)
    })),
    images: includeImages ? (json.images || []).slice(0, 6) : []
  };
}

async function browsePage(url, wantScreenshot) {
  if (!isUrlSafe(url)) {
    return { text: 'This URL cannot be accessed.', screenshotUrl: null };
  }
  let text = '';
  try {
    const res = await fetch(url, {
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; AnomAI/1.0)' },
      signal: AbortSignal.timeout(TOOL_EXEC_TIMEOUT_MS)
    });
    const html = await res.text();
    text = htmlToText(html).slice(0, 6000);
  } catch (e) {
    text = 'Could not fetch page content: ' + e.message;
  }

  let screenshotUrl = null;
  if (wantScreenshot) {
    try {
      const keyParam = MICROLINK_KEY ? ('&x-api-key=' + encodeURIComponent(MICROLINK_KEY)) : '';
      const mr = await fetch('https://api.microlink.io/?url=' + encodeURIComponent(url) + '&screenshot=true&meta=false&waitFor=1000' + keyParam, {
        signal: AbortSignal.timeout(TOOL_EXEC_TIMEOUT_MS)
      });
      const mj = await mr.json();
      if (mj.status === 'success' && mj.data && mj.data.screenshot && mj.data.screenshot.url) {
        screenshotUrl = mj.data.screenshot.url;
      }
    } catch (e) {}
  }

  return { text, screenshotUrl };
}

const TOOLS = TAVILY_KEY ? [
  {
    type: 'function',
    function: {
      name: 'web_search',
      description: 'Search the live web for current, real-world information: news, facts, prices, current software or game versions, or anything that could have changed since your training. Set include_images to true when the user wants to see or reference real images: textures, screenshots, product photos, game assets, and so on. Always use this instead of guessing when a question depends on up-to-date or specific real-world facts.',
      parameters: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'A short, specific search query.' },
          include_images: { type: 'boolean', description: 'True if real images related to the query would help the user.' }
        },
        required: ['query']
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'browse_page',
      description: 'Open a specific URL and read its real content. Set want_screenshot to true to also see what the page visually looks like. Use this whenever the user gives you a link, or after web_search when the snippet is not enough and you need the full page.',
      parameters: {
        type: 'object',
        properties: {
          url: { type: 'string', description: 'The full URL to open, including https://' },
          want_screenshot: { type: 'boolean', description: 'True if the visual appearance of the page matters: layout, design, or an image/texture shown on the page.' }
        },
        required: ['url']
      }
    }
  }
] : [];

async function execTool(name, args) {
  if (name === 'web_search') {
    return await tavilySearch(args.query, !!args.include_images);
  }
  if (name === 'browse_page') {
    const { text, screenshotUrl } = await browsePage(args.url, !!args.want_screenshot);
    return { text, screenshot: screenshotUrl ? 'attached below as an image' : null, _screenshotUrl: screenshotUrl };
  }
  return { error: 'Unknown tool: ' + name };
}

async function runToolLoop(baseMsgs) {
  if (!TAVILY_KEY || !NARA_KEY) return null;

  const msgs = baseMsgs.slice();
  const loopStart = Date.now();

  for (let round = 0; round < MAX_TOOL_ROUNDS; round++) {
    if (Date.now() - loopStart > TOOL_LOOP_HARD_BUDGET_MS) return null;
    const isLastRound = round === MAX_TOOL_ROUNDS - 1;

    let res;
    try {
      res = await fetch(NARA_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${NARA_KEY}` },
        body: JSON.stringify({
          model: NARA_MODEL,
          messages: msgs,
          max_tokens: 2048,
          temperature: 0.4,
          stream: false,
          tools: isLastRound ? undefined : TOOLS,
          tool_choice: isLastRound ? 'none' : 'auto'
        }),
        signal: AbortSignal.timeout(MODEL_CALL_TIMEOUT_MS)
      });
    } catch (e) {
      return null;
    }
    if (!res.ok) return null;

    let json;
    try { json = await res.json(); } catch (_) { return null; }
    const message = json.choices && json.choices[0] && json.choices[0].message;
    if (!message) return null;

    const toolCalls = message.tool_calls;
    if (!toolCalls || !toolCalls.length) {
      return message.content ? { finalText: message.content } : null;
    }

    if (Date.now() - loopStart > TOOL_LOOP_HARD_BUDGET_MS) return null;

    msgs.push({ role: 'assistant', content: message.content || null, tool_calls: toolCalls });

    const executed = await Promise.all(toolCalls.map(async (tc) => {
      let args = {};
      try { args = JSON.parse(tc.function.arguments || '{}'); } catch (_) {}
      try {
        return { tc, result: await execTool(tc.function.name, args) };
      } catch (e) {
        return { tc, result: { error: 'Tool failed: ' + e.message } };
      }
    }));

    for (const { tc, result } of executed) {
      const screenshotUrl = result._screenshotUrl;
      delete result._screenshotUrl;
      msgs.push({ role: 'tool', tool_call_id: tc.id, content: JSON.stringify(result).slice(0, 8000) });
      if (screenshotUrl) {
        msgs.push({
          role: 'user',
          content: [
            { type: 'text', text: 'Here is what that page actually looks like:' },
            { type: 'image_url', image_url: { url: screenshotUrl } }
          ]
        });
      }
    }
  }
  return null;
}

function chunkedStreamResponse(fullText) {
  const processed = processImage(fullText);
  const CHUNK_SIZE = 60;
  const stream = new ReadableStream({
    async start(ctrl) {
      try {
        for (let i = 0; i < processed.length; i += CHUNK_SIZE) {
          ctrl.enqueue(sse({ t: processed.slice(i, i + CHUNK_SIZE) }));
          await new Promise(r => setTimeout(r, 10));
        }
        ctrl.enqueue(sse({ done: true, full: processed }));
      } catch (e) {
        ctrl.enqueue(sse({ error: `Stream error: ${e.message}` }));
      } finally {
        ctrl.close();
      }
    }
  });
  return new Response(stream, { status: 200, headers: SSE_HEADERS });
}

export default async (req) => {
  if (req.method === 'OPTIONS') return new Response('OK', { status: 200, headers: CORS });
  if (req.method !== 'POST') return new Response(JSON.stringify({ error: 'Method not allowed' }), { status: 405, headers: { 'Content-Type': 'application/json', ...CORS } });

  const callerEmail = await verifyCaller(req.headers.get('authorization'));
  if (!callerEmail) {
    return new Response(JSON.stringify({ error: 'Unauthorized. Please sign in again.' }), { status: 401, headers: { 'Content-Type': 'application/json', ...CORS } });
  }
  const withinLimit = await checkRateLimit(callerEmail);
  if (!withinLimit) {
    return new Response(JSON.stringify({ error: 'Too many requests. Please slow down and try again in a few minutes.' }), { status: 429, headers: { 'Content-Type': 'application/json', ...CORS } });
  }

  if (!NARA_KEY) {
    return new Response(sse({ error: 'Server misconfigured: NARA_KEY environment variable is not set.' }), { status: 200, headers: SSE_HEADERS });
  }

  let body;
  try { body = await req.json(); }
  catch { return new Response(sse({ error: 'Invalid JSON' }), { status: 200, headers: SSE_HEADERS }); }

  const { messages = [], max_tokens = 16384, system, has_media } = body;
  const allMsgs = [];
  if (system) allMsgs.push({ role: 'system', content: system });
  allMsgs.push(...messages);

  const lastUser = [...allMsgs].reverse().find(m => m.role === 'user');
  const lastText = typeof lastUser?.content === 'string'
    ? lastUser.content
    : (Array.isArray(lastUser?.content) ? lastUser.content.filter(b => b.type === 'text').map(b => b.text).join(' ') : '');

  if (!has_media && IMG_KWS.some(kw => lastText.toLowerCase().includes(kw)) && !CODE_KWS.test(lastText)) {
    const desc = extractImgDesc(lastText) || lastText;
    const url = `https://image.pollinations.ai/prompt/${encodeURIComponent(desc)}?width=1024&height=1024&nologo=true&seed=${Math.floor(Math.random()*99999)}&enhance=true&model=flux`;
    return chunkedStreamResponse(`GENERATED_IMG:${url}`);
  }

  const nonSys = allMsgs.filter(m => m.role !== 'system');
  const sys    = system || allMsgs.find(m => m.role === 'system')?.content || '';
  const msgs   = buildMsgs(nonSys, sys);

  let toolFinalText = null;
  try {
    const loopResult = await runToolLoop(msgs);
    if (loopResult && loopResult.finalText) toolFinalText = loopResult.finalText;
  } catch (e) {
    // Tool augmentation failed for any reason — msgs was never touched, fall through below.
  }

  if (toolFinalText) {
    return chunkedStreamResponse(toolFinalText);
  }

  let upstream;
  try {
    upstream = await fetch(NARA_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${NARA_KEY}` },
      body: JSON.stringify({ model: NARA_MODEL, messages: msgs, max_tokens: Math.min(max_tokens, 32768), temperature: 0.7, stream: true })
    });
  } catch (e) {
    return new Response(sse({ error: `Connection failed: ${e.message}` }), { status: 200, headers: SSE_HEADERS });
  }

  if (!upstream.ok || !upstream.body) {
    let msg = `HTTP ${upstream.status}`;
    try { msg = (await upstream.json())?.error?.message || msg; } catch (_) {}
    return new Response(sse({ error: `Anom AI: ${msg}` }), { status: 200, headers: SSE_HEADERS });
  }

  const reader  = upstream.body.getReader();
  const decoder = new TextDecoder();

  const stream = new ReadableStream({
    async start(ctrl) {
      let lineBuf = '';
      let rawBuf  = '';
      let fullText = '';

      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          const chunk = decoder.decode(value, { stream: true });
          rawBuf  += chunk;
          lineBuf += chunk;
          const lines = lineBuf.split('\n');
          lineBuf = lines.pop();
          for (const line of lines) {
            const s = line.trim();
            if (!s || s === 'data: [DONE]') continue;
            if (!s.startsWith('data: ')) continue;
            try {
              const json = JSON.parse(s.slice(6));
              const delta = json.choices?.[0]?.delta?.content
                ?? json.choices?.[0]?.message?.content
                ?? json.choices?.[0]?.text
                ?? null;
              if (typeof delta === 'string' && delta) {
                fullText += delta;
                ctrl.enqueue(sse({ t: delta }));
              }
            } catch (_) {}
          }
        }

        if (!fullText && rawBuf.trim()) {
          let parsed = false;
          try {
            const json = JSON.parse(rawBuf.trim());
            const t = json.choices?.[0]?.message?.content ?? json.choices?.[0]?.text ?? json.content ?? json.text ?? '';
            if (t) { fullText = t; ctrl.enqueue(sse({ t })); parsed = true; }
          } catch (_) {}

          if (!parsed) {
            for (const line of rawBuf.split('\n')) {
              const s = line.trim();
              if (!s.startsWith('data: ') || s === 'data: [DONE]') continue;
              try {
                const json = JSON.parse(s.slice(6));
                const t = json.choices?.[0]?.delta?.content ?? json.choices?.[0]?.message?.content ?? '';
                if (t) { fullText += t; ctrl.enqueue(sse({ t })); }
              } catch (_) {}
            }
          }
        }

        if (!fullText) {
          ctrl.enqueue(sse({ error: `Empty response. Raw (first 300 chars): ${rawBuf.slice(0, 300)}` }));
        } else {
          const processed = processImage(fullText);
          ctrl.enqueue(sse({ done: true, full: processed }));
        }
      } catch (e) {
        ctrl.enqueue(sse({ error: `Stream error: ${e.message}` }));
      } finally {
        ctrl.close();
      }
    }
  });

  return new Response(stream, { status: 200, headers: SSE_HEADERS });
};
