const MIN_COMMENT_CHARS = 15;

function countChars(str) {
  return [...String(str || '').trim()].length;
}

function isForbiddenQqEmail(email) {
  const lower = String(email || '').trim().toLowerCase();
  const atIdx = lower.lastIndexOf('@');
  if (atIdx === -1) return false;
  const domain = lower.slice(atIdx + 1);
  return domain === 'qq.com' || domain.endsWith('.qq.com');
}

function isValidEmailFormat(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(email || '').trim());
}

function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function hmacSha256(key, data) {
  const enc = new TextEncoder();
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    typeof key === 'string' ? enc.encode(key) : key,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return crypto.subtle.sign('HMAC', cryptoKey, enc.encode(data));
}

async function sha256Hex(data) {
  const enc = new TextEncoder();
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(data));
  return toHex(digest);
}

async function createPresignedPutUrl({ endpoint, bucket, key, accessKeyId, secretKey, expiresIn = 300 }) {
  const url = new URL(endpoint);
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const region = 'auto';
  const service = 's3';
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const canonicalUri = `/${bucket}/${key}`;
  const host = url.host;
  const queryParams = new URLSearchParams({
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `${accessKeyId}/${credentialScope}`,
    'X-Amz-Date': amzDate,
    'X-Amz-Expires': String(expiresIn),
    'X-Amz-SignedHeaders': 'host',
  });
  queryParams.sort();
  const canonicalRequest = [
    'PUT',
    canonicalUri,
    queryParams.toString(),
    `host:${host}\n`,
    'host',
    'UNSIGNED-PAYLOAD',
  ].join('\n');

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    await sha256Hex(canonicalRequest),
  ].join('\n');

  const kDate = await hmacSha256(`AWS4${secretKey}`, dateStamp);
  const kRegion = await hmacSha256(kDate, region);
  const kService = await hmacSha256(kRegion, service);
  const kSigning = await hmacSha256(kService, 'aws4_request');
  const signature = toHex(await hmacSha256(kSigning, stringToSign));
  queryParams.set('X-Amz-Signature', signature);
  return `${url.origin}${canonicalUri}?${queryParams.toString()}`;
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders },
  });
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function splitTableRow(line) {
  let trimmed = line.trim();
  if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
  if (trimmed.endsWith('|')) trimmed = trimmed.slice(0, -1);
  return trimmed.split('|').map((cell) => cell.trim());
}

function isTableDelimiterLine(line) {
  const cells = splitTableRow(line);
  if (!cells.length) return false;
  return cells.every((c) => /^:?-{3,}:?$/.test(c));
}

function getColumnAlignments(delimiterLine) {
  return splitTableRow(delimiterLine).map((c) => {
    const left = c.startsWith(':');
    const right = c.endsWith(':');
    if (left && right) return 'center';
    if (right) return 'right';
    if (left) return 'left';
    return '';
  });
}

function renderInlineMarkdown(escapedText) {
  let out = escapedText;
  out = out.replace(/!\[([^\]]*)\]\((https?:\/\/[^\s)]+)\)/g, (_m, alt, url) => {
    return `<img src="${url}" alt="${alt}" style="max-width:100%;height:auto;display:block;margin:12px 0;" />`;
  });
  out = out.replace(/`([^`\n]+)`/g, (_m, code) => `<code>${code}</code>`);
  out = out.replace(/\*\*([^*\n]+)\*\*/g, (_m, bold) => `<strong>${bold}</strong>`);
  return out;
}

function hasLeadingTocMarker(md) {
  const normalized = String(md || '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    return /^\[toc\]$/i.test(trimmed);
  }
  return false;
}

function stripLeadingTocMarker(md) {
  const normalized = String(md || '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  let removed = false;
  const outLines = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!removed && !trimmed) {
      outLines.push(line);
      continue;
    }
    if (!removed && /^\[toc\]$/i.test(trimmed)) {
      removed = true;
      continue;
    }
    outLines.push(line);
  }
  return outLines.join('\n');
}

function renderSimpleMarkdown(md) {
  const normalized = stripLeadingTocMarker(String(md || '')).replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  const blocks = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (!line.trim()) {
      i += 1;
      continue;
    }

    const fenceMatch = line.match(/^```([a-zA-Z0-9_-]*)\s*$/);
    if (fenceMatch) {
      const lang = fenceMatch[1];
      const codeLines = [];
      i += 1;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length && /^```\s*$/.test(lines[i])) {
        i += 1;
      }
      const cls = lang ? ` class="language-${escapeHtml(lang)}"` : '';
      blocks.push(`<pre><code${cls}>${escapeHtml(codeLines.join('\n'))}</code></pre>`);
      continue;
    }

    if (
      line.includes('|') &&
      i + 1 < lines.length &&
      isTableDelimiterLine(lines[i + 1])
    ) {
      const headers = splitTableRow(line);
      const aligns = getColumnAlignments(lines[i + 1]);
      i += 2;
      const bodyRows = [];
      while (i < lines.length && lines[i].trim() && lines[i].includes('|') && !isTableDelimiterLine(lines[i])) {
        bodyRows.push(splitTableRow(lines[i]));
        i += 1;
      }
      const thHtml = headers
        .map((h, idx) => {
          const al = aligns[idx] ? ` style="text-align:${aligns[idx]}"` : '';
          return `<th${al}>${renderInlineMarkdown(escapeHtml(h))}</th>`;
        })
        .join('');
      const trHtml = bodyRows
        .map((row) => {
          const tds = headers
            .map((_h, idx) => {
              const al = aligns[idx] ? ` style="text-align:${aligns[idx]}"` : '';
              return `<td${al}>${renderInlineMarkdown(escapeHtml(row[idx] || ''))}</td>`;
            })
            .join('');
          return `<tr>${tds}</tr>`;
        })
        .join('');
      blocks.push(`<table><thead><tr>${thHtml}</tr></thead><tbody>${trHtml}</tbody></table>`);
      continue;
    }

    if (/^>\s?/.test(line)) {
      const quoteLines = [];
      while (i < lines.length && /^>\s?/.test(lines[i])) {
        quoteLines.push(lines[i].replace(/^>\s?/, ''));
        i += 1;
      }
      blocks.push(`<blockquote><p>${renderInlineMarkdown(escapeHtml(quoteLines.join('\n')))}</p></blockquote>`);
      continue;
    }

    const headingMatch = line.match(/^(#{1,6})\s+(.*)$/);
    if (headingMatch) {
      const level = headingMatch[1].length;
      blocks.push(`<h${level}>${renderInlineMarkdown(escapeHtml(headingMatch[2]))}</h${level}>`);
      i += 1;
      continue;
    }

    if (/^[-*]\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^[-*]\s+/.test(lines[i])) {
        const text = lines[i].replace(/^[-*]\s+/, '');
        items.push(`<li>${renderInlineMarkdown(escapeHtml(text))}</li>`);
        i += 1;
      }
      blocks.push(`<ul>${items.join('')}</ul>`);
      continue;
    }

    if (/^\d+\.\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i])) {
        const text = lines[i].replace(/^\d+\.\s+/, '');
        items.push(`<li>${renderInlineMarkdown(escapeHtml(text))}</li>`);
        i += 1;
      }
      blocks.push(`<ol>${items.join('')}</ol>`);
      continue;
    }

    const paraLines = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^```([a-zA-Z0-9_-]*)\s*$/.test(lines[i]) &&
      !/^>\s?/.test(lines[i]) &&
      !/^(#{1,6})\s+/.test(lines[i]) &&
      !/^[-*]\s+/.test(lines[i]) &&
      !/^\d+\.\s+/.test(lines[i]) &&
      !(lines[i].includes('|') && i + 1 < lines.length && isTableDelimiterLine(lines[i + 1]))
    ) {
      paraLines.push(lines[i]);
      i += 1;
    }
    blocks.push(`<p>${renderInlineMarkdown(escapeHtml(paraLines.join('\n')))}</p>`);
  }

  return blocks.join('\n');
}

function getThemeFromRequest(request) {
  const cookieHeader = request.headers.get('Cookie') || '';
  const m = cookieHeader.match(/(?:^|;\s*)blog_bg_theme=(darkgray|light|black)(?:;|$)/);
  return m ? m[1] : 'darkgray';
}

function isAdminAuthorized(request, env) {
  if (!env.ADMIN_TOKEN) return true;
  const headerToken = request.headers.get('X-Admin-Token') || '';
  const authHeader = request.headers.get('Authorization') || '';
  const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  return headerToken === env.ADMIN_TOKEN || bearerToken === env.ADMIN_TOKEN;
}

async function sendNotificationEmail(env, { subject, text }) {
  const apiKey = String(env.MAIL_API_KEY || '').trim();
  const fromAddr = String(env.MAIL_FROM || '').trim();
  const toAddr = String(env.NOTIFY_EMAIL || '').trim();
  const missing = [];
  if (!apiKey) missing.push('MAIL_API_KEY');
  if (!fromAddr) missing.push('MAIL_FROM');
  if (!toAddr) missing.push('NOTIFY_EMAIL');

  if (missing.length > 0) {
    return { queued: false, reason: `缺少环境变量: ${missing.join(', ')}` };
  }

  const defaultMailUrl = 'https://' + 'api.resend.com/emails';
  const endpoint = String(env.MAIL_API_URL || defaultMailUrl).trim();
  const toList = toAddr.split(',').map((s) => s.trim()).filter(Boolean);

  try {
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: fromAddr,
        to: toList,
        subject,
        text,
      }),
    });
    const rawBody = await resp.text().catch(() => '');
    let parsedBody = rawBody;
    try {
      parsedBody = JSON.parse(rawBody);
    } catch (_e) {}
    return {
      queued: resp.ok,
      status: resp.status,
      providerResponse: parsedBody,
    };
  } catch (err) {
    return {
      queued: false,
      status: 500,
      reason: err && err.message ? err.message : '发信请求异常',
    };
  }
}

async function ensureSubscribersTableSafe(env) {
  if (!env.DB) return;
  try {
    await env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS subscribers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        author_id INTEGER DEFAULT 1,
        email TEXT NOT NULL UNIQUE,
        is_read INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
      )`
    ).run();
  } catch (_e) {}
  try {
    await env.DB.prepare(`ALTER TABLE subscribers ADD COLUMN created_at TEXT DEFAULT CURRENT_TIMESTAMP`).run();
  } catch (_e) {}
  try {
    await env.DB.prepare(`ALTER TABLE subscribers ADD COLUMN is_read INTEGER DEFAULT 0`).run();
  } catch (_e) {}
}

async function ensureCommentsTableSafe(env) {
  if (!env.DB) return;
  try {
    await env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        post_id INTEGER NOT NULL,
        author TEXT NOT NULL,
        email TEXT NOT NULL DEFAULT '',
        content TEXT NOT NULL,
        is_read INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
      )`
    ).run();
  } catch (_e) {}
  try {
    await env.DB.prepare(`ALTER TABLE comments ADD COLUMN email TEXT NOT NULL DEFAULT ''`).run();
  } catch (_e) {}
  try {
    await env.DB.prepare(`ALTER TABLE comments ADD COLUMN is_read INTEGER DEFAULT 0`).run();
  } catch (_e) {}
}

async function ensureViewsColumnSafe(env) {
  if (!env.DB) return;
  try {
    await env.DB.prepare(`ALTER TABLE posts ADD COLUMN views INTEGER DEFAULT 0`).run();
  } catch (_e) {}
}

async function incrementPostViews(env, postId) {
  if (!env.DB || !postId) return;
  const sql = `UPDATE posts SET views = COALESCE(views, 0) + 1 WHERE id = ? AND status = 'published'`;
  try {
    await env.DB.prepare(sql).bind(postId).run();
  } catch (err) {
    const msg = String(err && err.message ? err.message : err);
    if (msg.includes('no such column') || msg.includes('views')) {
      await ensureViewsColumnSafe(env);
      try {
        await env.DB.prepare(sql).bind(postId).run();
      } catch (_e) {}
    }
  }
}

async function queryWithViewsFallback(env, sqlWithViews, sqlWithoutViews, binds) {
  try {
    return await env.DB.prepare(sqlWithViews).bind(...binds).all();
  } catch (err) {
    const msg = String(err && err.message ? err.message : err);
    if (msg.includes('no such column') || msg.includes('views')) {
      await ensureViewsColumnSafe(env);
      try {
        return await env.DB.prepare(sqlWithViews).bind(...binds).all();
      } catch (_e) {
        return await env.DB.prepare(sqlWithoutViews).bind(...binds).all();
      }
    }
    throw err;
  }
}

async function deletePostAndMedia(env, userId, postId) {
  if (!postId) return;
  const { results } = await env.DB.prepare(
    `SELECT r2_key FROM post_media WHERE post_id = ? AND user_id = ?`
  ).bind(postId, userId).all();
  for (const item of results || []) {
    if (env.BUCKET && item.r2_key) {
      await env.BUCKET.delete(item.r2_key);
    }
  }
  await env.DB.prepare(`DELETE FROM post_media WHERE post_id = ? AND user_id = ?`).bind(postId, userId).run();
  await env.DB.prepare(`DELETE FROM posts WHERE id = ? AND user_id = ?`).bind(postId, userId).run();
}

async function cleanupUnusedPostMedia(env, userId, postId, contentMd) {
  if (!postId) return;
  const mdText = contentMd || '';
  const { results } = await env.DB.prepare(
    `SELECT id, r2_key, public_url FROM post_media WHERE post_id = ? AND user_id = ?`
  ).bind(postId, userId).all();

  for (const item of results || []) {
    const usedByUrl = item.public_url && mdText.includes(item.public_url);
    const usedByKey = item.r2_key && mdText.includes(item.r2_key);
    if (!usedByUrl && !usedByKey) {
      if (env.BUCKET && item.r2_key) {
        await env.BUCKET.delete(item.r2_key);
      }
      await env.DB.prepare(`DELETE FROM post_media WHERE id = ? AND user_id = ?`).bind(item.id, userId).run();
    }
  }
}

async function cleanupPublishedRelatedDraftsAndTrash(env, userId, currentPostId, publishedTitle, status) {
  if (!env.DB) return;

  const cleanTitle = String(publishedTitle || '').trim();
  if (status === 'published' && cleanTitle) {
    const { results: dupDrafts } = await env.DB.prepare(
      `SELECT id FROM posts WHERE user_id = ? AND status = 'draft' AND id != ? AND trim(title) = ?`
    ).bind(userId, currentPostId || 0, cleanTitle).all();
    for (const d of dupDrafts || []) {
      await deletePostAndMedia(env, userId, d.id);
    }

    const { results: dupTrash } = await env.DB.prepare(
      `SELECT id FROM posts WHERE user_id = ? AND status = 'trash' AND id != ? AND trim(title) = ?`
    ).bind(userId, currentPostId || 0, cleanTitle).all();
    for (const t of dupTrash || []) {
      await deletePostAndMedia(env, userId, t.id);
    }
  }

  const { results: drafts } = await env.DB.prepare(
    `SELECT id, title, content_md FROM posts WHERE user_id = ? AND status = 'draft' AND id != ?`
  ).bind(userId, currentPostId || 0).all();
  for (const draft of drafts || []) {
    const t = String(draft.title || '').trim();
    const c = String(draft.content_md || '').trim();
    const isEmptyTitle = !t || t === '无标题草稿';
    if (isEmptyTitle && !c) {
      await deletePostAndMedia(env, userId, draft.id);
    } else {
      await cleanupUnusedPostMedia(env, userId, draft.id, draft.content_md);
    }
  }

  const { results: trashed } = await env.DB.prepare(
    `SELECT id, content_md FROM posts WHERE user_id = ? AND status = 'trash'`
  ).bind(userId).all();
  for (const item of trashed || []) {
    await cleanupUnusedPostMedia(env, userId, item.id, item.content_md);
  }
}

async function handleApi(request, env, reqUrl) {
  const path = reqUrl.pathname;
  const method = request.method;
  const userId = 1;

  if (path.startsWith('/api/admin/') && !isAdminAuthorized(request, env)) {
    return jsonResponse({ error: 'Unauthorized' }, 401);
  }

  if (method === 'GET' && path === '/api/public/posts') {
    const uid = reqUrl.searchParams.get('uid') || '1';
    const cat = reqUrl.searchParams.get('cat');
    let whereSql = ` WHERE user_id = ? AND status = 'published'`;
    const binds = [uid];
    if (cat && cat !== '0') {
      whereSql += ` AND category_id = ?`;
      binds.push(cat);
    }
    const sqlWithViews = `SELECT id, title, post_type, category_id, COALESCE(views, 0) AS views, created_at, substr(content_md, 1, 200) AS summary FROM posts${whereSql} ORDER BY id DESC LIMIT 50`;
    const sqlWithoutViews = `SELECT id, title, post_type, category_id, 0 AS views, created_at, substr(content_md, 1, 200) AS summary FROM posts${whereSql} ORDER BY id DESC LIMIT 50`;
    const { results } = await queryWithViewsFallback(env, sqlWithViews, sqlWithoutViews, binds);
    return jsonResponse({ posts: results }, 200, { 'Cache-Control': 'public, max-age=300' });
  }

  const pubPostMatch = path.match(/^\/api\/public\/posts\/(\d+)$/);
  if (method === 'GET' && pubPostMatch) {
    await incrementPostViews(env, pubPostMatch[1]);
    let post;
    try {
      post = await env.DB.prepare(
        `SELECT *, COALESCE(views, 0) AS views FROM posts WHERE id = ? AND status = 'published'`
      ).bind(pubPostMatch[1]).first();
    } catch (_err) {
      post = await env.DB.prepare(
        `SELECT * FROM posts WHERE id = ? AND status = 'published'`
      ).bind(pubPostMatch[1]).first();
      if (post) post.views = 0;
    }
    if (!post) return jsonResponse({ error: 'Not found' }, 404);
    return jsonResponse({ post }, 200, { 'Cache-Control': 'public, max-age=3600' });
  }

  if (method === 'GET' && path === '/api/public/categories') {
    const uid = reqUrl.searchParams.get('uid') || '1';
    const { results } = await env.DB.prepare(
      `SELECT c.id, c.name, COUNT(p.id) AS count
       FROM categories c
       LEFT JOIN posts p ON c.id = p.category_id AND p.status = 'published'
       WHERE c.user_id = ? GROUP BY c.id`
    ).bind(uid).all();
    return jsonResponse({ categories: results });
  }

  if (method === 'POST' && path === '/api/public/subscribe') {
    await ensureSubscribersTableSafe(env);
    const { email, author_id = 1 } = await request.json();
    const cleanEmail = String(email || '').trim().toLowerCase();
    if (!cleanEmail || !cleanEmail.includes('@')) {
      return jsonResponse({ error: '邮箱格式无效' }, 400);
    }
    try {
      await env.DB.prepare(
        `INSERT INTO subscribers (author_id, email, is_read) VALUES (?, ?, 0)
         ON CONFLICT(email) DO UPDATE SET is_read = 0`
      ).bind(author_id, cleanEmail).run();
    } catch (_err) {
      await env.DB.prepare(
        `INSERT OR IGNORE INTO subscribers (email) VALUES (?)`
      ).bind(cleanEmail).run();
    }
    const mailResult = await sendNotificationEmail(env, {
      subject: `[xiaowan.uk] 新邮箱订阅: ${cleanEmail}`,
      text: `收到新的订阅邮箱: ${cleanEmail}`,
    });
    return jsonResponse({ success: true, message: '已记录订阅', mail: mailResult });
  }

  if (method === 'GET' && path === '/api/admin/notifications') {
    await ensureSubscribersTableSafe(env);
    await ensureCommentsTableSafe(env);
    let unreadSubscribers = 0;
    let unreadComments = 0;
    try {
      const subRow = await env.DB.prepare(
        `SELECT COUNT(*) AS cnt FROM subscribers WHERE COALESCE(is_read, 0) = 0`
      ).first();
      unreadSubscribers = Number(subRow?.cnt || 0);
    } catch (_e) {
      unreadSubscribers = 0;
    }
    try {
      const cmtRow = await env.DB.prepare(
        `SELECT COUNT(*) AS cnt FROM comments WHERE COALESCE(is_read, 0) = 0`
      ).first();
      unreadComments = Number(cmtRow?.cnt || 0);
    } catch (_e) {
      unreadComments = 0;
    }
    return jsonResponse({
      unread_subscribers: unreadSubscribers,
      unread_comments: unreadComments,
    });
  }

  if (method === 'POST' && path === '/api/admin/notifications/read') {
    await ensureSubscribersTableSafe(env);
    await ensureCommentsTableSafe(env);
    const body = await request.json().catch(() => ({}));
    const target = body?.target || 'all';
    if (target === 'subscribers' || target === 'all') {
      try {
        await env.DB.prepare(`UPDATE subscribers SET is_read = 1 WHERE COALESCE(is_read, 0) = 0`).run();
      } catch (_e) {}
    }
    if (target === 'comments' || target === 'all') {
      try {
        await env.DB.prepare(`UPDATE comments SET is_read = 1 WHERE COALESCE(is_read, 0) = 0`).run();
      } catch (_e) {}
    }
    return jsonResponse({ success: true });
  }

  if (method === 'GET' && path === '/api/admin/subscribers') {
    await ensureSubscribersTableSafe(env);
    let rows = [];
    try {
      const { results } = await env.DB.prepare(
        `SELECT id, email, COALESCE(is_read, 0) AS is_read, COALESCE(created_at, '') AS created_at FROM subscribers ORDER BY id DESC LIMIT 500`
      ).all();
      rows = results || [];
    } catch (_err) {
      const { results } = await env.DB.prepare(
        `SELECT rowid AS id, email, 0 AS is_read, '' AS created_at FROM subscribers ORDER BY rowid DESC LIMIT 500`
      ).all();
      rows = results || [];
    }
    return jsonResponse({ total: rows.length, subscribers: rows });
  }

  const adminSubDelMatch = path.match(/^\/api\/admin\/subscribers\/(\d+)$/);
  if (method === 'DELETE' && adminSubDelMatch) {
    await ensureSubscribersTableSafe(env);
    const subId = adminSubDelMatch[1];
    try {
      await env.DB.prepare(`DELETE FROM subscribers WHERE id = ?`).bind(subId).run();
    } catch (_err) {
      await env.DB.prepare(`DELETE FROM subscribers WHERE rowid = ?`).bind(subId).run();
    }
    return jsonResponse({ success: true });
  }

  if (method === 'GET' && path === '/api/admin/comments') {
    await ensureCommentsTableSafe(env);
    let rows = [];
    try {
      const { results } = await env.DB.prepare(
        `SELECT c.id, c.post_id, COALESCE(p.title, '') AS post_title, c.author, c.email, c.content, COALESCE(c.is_read, 0) AS is_read, COALESCE(c.created_at, '') AS created_at
         FROM comments c
         LEFT JOIN posts p ON p.id = c.post_id
         ORDER BY c.id DESC LIMIT 500`
      ).all();
      rows = results || [];
    } catch (_err) {
      const { results } = await env.DB.prepare(
        `SELECT id, post_id, '' AS post_title, author, email, content, 0 AS is_read, COALESCE(created_at, '') AS created_at
         FROM comments ORDER BY id DESC LIMIT 500`
      ).all();
      rows = results || [];
    }
    return jsonResponse({ total: rows.length, comments: rows });
  }

  const adminCmtDelMatch = path.match(/^\/api\/admin\/comments\/(\d+)$/);
  if (method === 'DELETE' && adminCmtDelMatch) {
    await ensureCommentsTableSafe(env);
    await env.DB.prepare(`DELETE FROM comments WHERE id = ?`).bind(adminCmtDelMatch[1]).run();
    return jsonResponse({ success: true });
  }

  const postCommentsMatch = path.match(/^\/api\/public\/posts\/(\d+)\/comments$/);
  if (method === 'GET' && postCommentsMatch) {
    await ensureCommentsTableSafe(env);
    const { results } = await env.DB.prepare(
      `SELECT id, post_id, author, content, created_at FROM comments WHERE post_id = ? ORDER BY id DESC LIMIT 100`
    ).bind(postCommentsMatch[1]).all();
    return jsonResponse({ comments: results || [] });
  }

  if (method === 'POST' && path === '/api/public/comments') {
    await ensureCommentsTableSafe(env);
    const body = await request.json().catch(() => null);
    if (!body) {
      return jsonResponse({ error: '请求体格式错误' }, 400);
    }

    const postId = Number(body.post_id || 0);
    const cleanAuthor = String(body.author || '').trim().slice(0, 32) || '访客';
    const cleanEmail = String(body.email || '').trim().toLowerCase();
    const cleanContent = String(body.content || '').trim();

    if (!postId) {
      return jsonResponse({ error: '缺少有效的文章 ID' }, 400);
    }
    if (!cleanEmail || !isValidEmailFormat(cleanEmail)) {
      return jsonResponse({ error: '请填写有效的邮箱地址' }, 400);
    }
    if (isForbiddenQqEmail(cleanEmail)) {
      return jsonResponse({ error: '请留非 QQ 邮箱 (不接受 qq.com), 否则无法提交留言' }, 400);
    }
    if (!cleanContent || countChars(cleanContent) < MIN_COMMENT_CHARS) {
      return jsonResponse({ error: `想法或问题至少需要 ${MIN_COMMENT_CHARS} 个字` }, 400);
    }

    const row = await env.DB.prepare(
      `INSERT INTO comments (post_id, author, email, content, is_read) VALUES (?, ?, ?, ?, 0) RETURNING id, post_id, author, content, created_at`
    ).bind(postId, cleanAuthor, cleanEmail, cleanContent).first();

    const mailResult = await sendNotificationEmail(env, {
      subject: `[xiaowan.uk] 文章 #${postId} 新留言 (${cleanAuthor})`,
      text: `文章 ID: ${postId}\n留言人: ${cleanAuthor}\n邮箱: ${cleanEmail}\n内容:\n${cleanContent}`,
    });
    return jsonResponse({ success: true, comment: row, mail: mailResult });
  }

  if (method === 'POST' && path === '/api/admin/posts/init') {
    const row = await env.DB.prepare(
      `INSERT INTO posts (user_id, title, content_md, status) VALUES (?, '无标题草稿', '', 'draft') RETURNING id`
    ).bind(userId).first();
    return jsonResponse({ id: row.id });
  }

  if (method === 'POST' && path === '/api/admin/posts/save') {
    const { id, title, content_md, category_id, post_type, status } = await request.json();
    const targetStatus = status || 'published';
    let savedId = id;
    if (id) {
      await env.DB.prepare(
        `UPDATE posts SET title = ?, content_md = ?, category_id = ?, post_type = ?, status = ?, updated_at = CURRENT_TIMESTAMP
         WHERE id = ? AND user_id = ?`
      ).bind(title, content_md, category_id || 1, post_type || 'essay', targetStatus, id, userId).run();
      await cleanupUnusedPostMedia(env, userId, id, content_md);
    } else {
      const row = await env.DB.prepare(
        `INSERT INTO posts (user_id, title, content_md, category_id, post_type, status) VALUES (?, ?, ?, ?, ?, ?) RETURNING id`
      ).bind(userId, title, content_md, category_id || 1, post_type || 'essay', targetStatus).first();
      savedId = row.id;
      await cleanupUnusedPostMedia(env, userId, savedId, content_md);
    }
    await cleanupPublishedRelatedDraftsAndTrash(env, userId, savedId, title, targetStatus);
    return jsonResponse({ success: true, id: savedId });
  }

  if (method === 'GET' && path === '/api/admin/posts') {
    const status = reqUrl.searchParams.get('status') || 'all';
    const categoryId = reqUrl.searchParams.get('category_id');
    let whereSql = ` WHERE p.user_id = ?`;
    const binds = [userId];
    if (status !== 'all') {
      whereSql += ` AND p.status = ?`;
      binds.push(status);
    }
    if (categoryId) {
      whereSql += ` AND p.category_id = ?`;
      binds.push(categoryId);
    }
    const sqlWithViews = `SELECT p.id, p.title, p.status, p.post_type, p.category_id, COALESCE(p.views, 0) AS views, p.created_at, c.name AS category_name FROM posts p LEFT JOIN categories c ON p.category_id = c.id${whereSql} ORDER BY p.updated_at DESC`;
    const sqlWithoutViews = `SELECT p.id, p.title, p.status, p.post_type, p.category_id, 0 AS views, p.created_at, c.name AS category_name FROM posts p LEFT JOIN categories c ON p.category_id = c.id${whereSql} ORDER BY p.updated_at DESC`;
    const { results } = await queryWithViewsFallback(env, sqlWithViews, sqlWithoutViews, binds);
    return jsonResponse({ posts: results });
  }

  const adminPostMatch = path.match(/^\/api\/admin\/posts\/(\d+)$/);
  if (method === 'GET' && adminPostMatch) {
    let post;
    try {
      post = await env.DB.prepare(
        `SELECT *, COALESCE(views, 0) AS views FROM posts WHERE id = ? AND user_id = ?`
      ).bind(adminPostMatch[1], userId).first();
    } catch (_err) {
      post = await env.DB.prepare(
        `SELECT * FROM posts WHERE id = ? AND user_id = ?`
      ).bind(adminPostMatch[1], userId).first();
      if (post) post.views = 0;
    }
    return jsonResponse({ post });
  }

  if (method === 'DELETE' && adminPostMatch) {
    const postId = adminPostMatch[1];
    const hard = reqUrl.searchParams.get('hard') === 'true';
    if (!hard) {
      await env.DB.prepare(
        `UPDATE posts SET status = 'trash' WHERE id = ? AND user_id = ?`
      ).bind(postId, userId).run();
      return jsonResponse({ success: true });
    }
    await deletePostAndMedia(env, userId, postId);
    return jsonResponse({ success: true });
  }

  if (method === 'POST' && path === '/api/admin/categories') {
    const { name } = await request.json();
    const cat = await env.DB.prepare(
      `INSERT INTO categories (user_id, name) VALUES (?, ?) RETURNING id, name`
    ).bind(userId, name).first();
    return jsonResponse({ category: cat });
  }

  if (method === 'POST' && path === '/api/admin/upload-url') {
    const { post_id, dir_key, ext = 'webp', contentType } = await request.json();
    if (!post_id) return jsonResponse({ error: '缺少 post_id' }, 400);

    const cleanDirKey = String(dir_key || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 32);
    const dirSegment = cleanDirKey ? `post_${cleanDirKey}` : `post_${post_id}`;
    const safeExt = String(ext || 'webp').replace(/[^a-zA-Z0-9]/g, '').toLowerCase() || 'webp';
    const r2Key = `u${userId}/${dirSegment}/${Date.now()}.${safeExt}`;
    const publicDomain = (env.R2_PUBLIC_DOMAIN || '').replace(/\/+$/, '');
    const publicUrl = publicDomain ? `${publicDomain}/${r2Key}` : `${reqUrl.origin}/api/public/media/${r2Key}`;
    const bucketName = env.R2_BUCKET_NAME || 'blog-media';

    let uploadUrl;
    if (env.R2_ENDPOINT && env.R2_ACCESS_KEY_ID && env.R2_SECRET_ACCESS_KEY) {
      uploadUrl = await createPresignedPutUrl({
        endpoint: env.R2_ENDPOINT,
        bucket: bucketName,
        key: r2Key,
        accessKeyId: env.R2_ACCESS_KEY_ID,
        secretKey: env.R2_SECRET_ACCESS_KEY,
      });
    } else {
      const targetUrl = new URL('/api/admin/upload', reqUrl.origin);
      targetUrl.searchParams.set('key', r2Key);
      if (contentType) targetUrl.searchParams.set('type', contentType);
      uploadUrl = targetUrl.toString();
    }

    await env.DB.prepare(
      `INSERT INTO post_media (user_id, post_id, r2_key, public_url) VALUES (?, ?, ?, ?)`
    ).bind(userId, post_id, r2Key, publicUrl).run();

    return jsonResponse({ uploadUrl, publicUrl, r2Key });
  }

  if (method === 'PUT' && path === '/api/admin/upload') {
    const key = reqUrl.searchParams.get('key');
    if (!key) return jsonResponse({ error: '缺少 key' }, 400);
    if (!env.BUCKET) return jsonResponse({ error: '未绑定 BUCKET' }, 500);
    if (!request.body) return jsonResponse({ error: '上传内容为空' }, 400);

    const type = reqUrl.searchParams.get('type') || request.headers.get('Content-Type') || 'application/octet-stream';
    await env.BUCKET.put(key, request.body, {
      httpMetadata: { contentType: type },
    });
    return jsonResponse({ success: true, key });
  }

  return jsonResponse({ error: 'Not Found' }, 404);
}

async function renderPublicPostPage(request, env, postId) {
  await incrementPostViews(env, postId);
  let post;
  try {
    post = await env.DB.prepare(
      `SELECT id, title, content_md, COALESCE(views, 0) AS views, created_at FROM posts WHERE id = ? AND status = 'published'`
    ).bind(postId).first();
  } catch (_err) {
    post = await env.DB.prepare(
      `SELECT id, title, content_md, created_at FROM posts WHERE id = ? AND status = 'published'`
    ).bind(postId).first();
    if (post) post.views = 0;
  }

  if (!post) {
    return new Response('<h1>404 Not Found</h1>', {
      status: 404,
      headers: { 'Content-Type': 'text/html; charset=utf-8' },
    });
  }

  const initialTheme = getThemeFromRequest(request);
  const tocEnabledByPost = hasLeadingTocMarker(post.content_md);
  const bodyHtml = renderSimpleMarkdown(post.content_md);
  const safePostId = Number(post.id);
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(post.title)} - xiaowan.uk</title>
  <style>
    :root {
      --bg: #363b40;
      --text: #c8cfd8;
      --heading: #d8dee9;
      --muted: #9aa2ac;
      --link: #7aa2f7;
      --border: #484f57;
      --box-bg: #2f3439;
      --box-border: #484f57;
      --input-bg: #2b2f33;
      --input-border: #4c535b;
      --card-bg: #2b2f33;
      --card-border: #484f57;
      --btn-bg: #4c535b;
      --btn-hover: #5c646e;
      --code-bg: #2b2f33;
      --code-text: #c8cfd8;
      --inline-code-bg: #2b2f33;
      --inline-code-text: #c8cfd8;
      --quote-border: #636b73;
      --quote-text: #9aa2ac;
      --table-head: #2b2f33;
    }

    body.theme-light {
      --bg: #ffffff;
      --text: #222222;
      --heading: #111111;
      --muted: #666666;
      --link: #2b6695;
      --border: #e5eef7;
      --box-bg: #f4f7fb;
      --box-border: #d8dfea;
      --input-bg: #ffffff;
      --input-border: #b5cce4;
      --card-bg: #ffffff;
      --card-border: #e1e8f0;
      --btn-bg: #5c8ec6;
      --btn-hover: #4778b0;
      --code-bg: #2b2f33;
      --code-text: #c8cfd8;
      --inline-code-bg: #eef3f8;
      --inline-code-text: #1f4e78;
      --quote-border: #b5cce4;
      --quote-text: #555555;
      --table-head: #f4f7fb;
    }

    body.theme-black {
      --bg: #000000;
      --text: #d4dbe3;
      --heading: #f0f4f8;
      --muted: #8b949e;
      --link: #79c0ff;
      --border: #262b30;
      --box-bg: #0d1014;
      --box-border: #262b30;
      --input-bg: #12161b;
      --input-border: #30363d;
      --card-bg: #12161b;
      --card-border: #262b30;
      --btn-bg: #2b6695;
      --btn-hover: #387db5;
      --code-bg: #161b22;
      --code-text: #e6edf3;
      --inline-code-bg: #161b22;
      --inline-code-text: #79c0ff;
      --quote-border: #484f58;
      --quote-text: #9aa2ac;
      --table-head: #161b22;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      max-width: 1200px;
      margin: 28px auto 64px;
      padding: 0 32px;
      font-family: "Songti SC", "SimSun", "STSong", "Noto Serif CJK SC", Georgia, serif;
      font-size: 16px;
      line-height: 1.75;
      color: var(--text);
      background: var(--bg);
    }
    .top-nav { margin-bottom: 20px; font-size: 13px; font-family: "Microsoft YaHei", sans-serif; display: flex; justify-content: space-between; align-items: center; gap: 12px; }
    .top-nav a { color: var(--link); text-decoration: none; }
    .top-nav a:hover { text-decoration: underline; }
    .top-right-controls { display: inline-flex; align-items: center; gap: 10px; }
    .post-toc-slide-toggle {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      cursor: pointer;
      user-select: none;
      color: var(--text);
      font-size: 12px;
    }
    .post-toc-slide-toggle input {
      position: absolute;
      opacity: 0;
      width: 0;
      height: 0;
    }
    .post-toc-slide-track {
      position: relative;
      width: 34px;
      height: 18px;
      border-radius: 999px;
      background: #4b525a;
      transition: background-color 0.2s ease;
      display: inline-block;
      flex-shrink: 0;
    }
    .post-toc-slide-track::after {
      content: "";
      position: absolute;
      top: 2px;
      left: 2px;
      width: 14px;
      height: 14px;
      border-radius: 50%;
      background: #e6edf3;
      transition: transform 0.2s ease;
    }
    .post-toc-slide-toggle input:checked + .post-toc-slide-track {
      background: #2ea043;
    }
    .post-toc-slide-toggle input:checked + .post-toc-slide-track::after {
      transform: translateX(16px);
    }
    .post-outline-layout {
      display: flex;
      gap: 18px;
      align-items: flex-start;
    }
    .post-outline-sidebar {
      display: none;
      width: 220px;
      min-width: 180px;
      max-width: 250px;
      background: var(--box-bg);
      border: 1px solid var(--box-border);
      border-radius: 3px;
      padding: 10px 8px;
      flex-shrink: 0;
      font-family: "Microsoft YaHei", sans-serif;
    }
    .post-outline-sidebar.visible {
      display: block;
    }
    .post-outline-title {
      font-size: 12px;
      font-weight: bold;
      color: var(--muted);
      padding: 0 6px 8px;
      border-bottom: 1px solid var(--box-border);
      margin-bottom: 6px;
    }
    .post-outline-item {
      display: block;
      width: 100%;
      text-align: left;
      background: transparent;
      border: none;
      color: var(--text);
      font-size: 12px;
      line-height: 1.5;
      padding: 4px 6px;
      border-radius: 2px;
      cursor: pointer;
      font-family: "Microsoft YaHei", sans-serif;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .post-outline-item:hover {
      background: rgba(122, 162, 247, 0.14);
      color: var(--link);
    }
    .post-outline-content {
      flex: 1;
      min-width: 0;
    }
    .theme-switch { display: inline-flex; border: 1px solid var(--box-border); border-radius: 3px; overflow: hidden; background: var(--box-bg); }
    .theme-btn { border: none; background: transparent; color: var(--text); padding: 4px 10px; font-size: 12px; font-family: "Microsoft YaHei", sans-serif; font-weight: normal; cursor: pointer; }
    .theme-btn + .theme-btn { border-left: 1px solid var(--box-border); }
    .theme-btn.active { background: var(--btn-bg); color: #fff; font-weight: bold; }

    body > h1 {
      font-family: "Songti SC", "SimSun", "STSong", "Noto Serif CJK SC", Georgia, serif;
      font-size: 36px;
      font-weight: 600;
      color: var(--heading);
      margin-bottom: 8px;
      line-height: 1.35;
      letter-spacing: 1px;
    }
    .meta {
      color: var(--muted);
      font-size: 13px;
      font-family: "Microsoft YaHei", sans-serif;
      margin-bottom: 24px;
      padding-bottom: 12px;
      border-bottom: 1px solid var(--border);
    }

    .content h1 {
      font-family: "Songti SC", "SimSun", "STSong", "Noto Serif CJK SC", Georgia, serif;
      font-size: 36px;
      font-weight: 600;
      color: var(--heading);
      margin: 14px 0 22px;
      line-height: 1.35;
      letter-spacing: 1px;
    }
    .content h2 {
      font-family: "Songti SC", "SimSun", "STSong", "Noto Serif CJK SC", Georgia, serif;
      font-size: 24px;
      font-weight: 700;
      color: var(--heading);
      margin: 22px 0 18px;
      line-height: 1.4;
    }
    .content h3, .content h4, .content h5, .content h6 {
      font-family: "Songti SC", "SimSun", "STSong", "Noto Serif CJK SC", Georgia, serif;
      color: var(--heading);
      margin: 18px 0 12px;
      line-height: 1.4;
    }
    .content p { margin-bottom: 14px; white-space: pre-wrap; word-break: break-word; color: var(--text); }
    .content ul, .content ol { margin: 10px 0 14px 24px; }
    .content li { margin-bottom: 6px; white-space: pre-wrap; word-break: break-word; }
    .content blockquote {
      border-left: 3px solid var(--quote-border);
      padding: 2px 0 2px 16px;
      margin: 16px 0 16px 24px;
      color: var(--quote-text);
    }
    .content blockquote p {
      color: var(--quote-text);
      margin-bottom: 0;
    }
    .content :not(pre) > code {
      font-family: Consolas, "Courier New", monospace;
      background: var(--inline-code-bg);
      color: var(--inline-code-text);
      padding: 2px 6px;
      border-radius: 2px;
      font-size: 0.92em;
    }
    .content pre {
      background: var(--code-bg);
      color: var(--code-text);
      padding: 14px 18px;
      border-radius: 2px;
      margin: 16px 0;
      overflow-x: auto;
    }
    .content pre code {
      font-family: Consolas, "Courier New", monospace;
      font-size: 14px;
      background: transparent;
      color: inherit;
      padding: 0;
      display: block;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .content table { width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 14px; }
    .content th, .content td { border: 1px solid var(--box-border); padding: 8px 10px; text-align: left; }
    .content th { background: var(--table-head); font-weight: bold; color: var(--heading); }

    .box { margin-top: 32px; padding: 16px; border: 1px solid var(--box-border); background: var(--box-bg); border-radius: 3px; font-family: "Microsoft YaHei", sans-serif; }
    .box h2 { font-size: 15px; color: var(--link); margin-bottom: 10px; }
    .row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
    .field-label { display: block; font-size: 12px; font-weight: bold; margin-bottom: 4px; color: var(--text); }
    .field-block { margin-bottom: 10px; }
    input, textarea { width: 100%; padding: 8px 10px; border: 1px solid var(--input-border); border-radius: 2px; background: var(--input-bg); color: var(--text); font-size: 13px; font-family: "Microsoft YaHei", sans-serif; }
    .row input { flex: 1; min-width: 180px; }
    textarea { min-height: 80px; resize: vertical; margin-bottom: 4px; }
    .hint-line { display: flex; justify-content: space-between; font-size: 12px; color: var(--muted); margin-bottom: 8px; }
    button.submit-btn { padding: 7px 14px; background: var(--btn-bg); color: #fff; border: none; border-radius: 2px; cursor: pointer; font-size: 13px; font-weight: bold; font-family: "Microsoft YaHei", sans-serif; }
    button.submit-btn:hover { background: var(--btn-hover); }
    .msg { font-size: 12px; color: var(--link); margin-top: 6px; min-height: 18px; }
    .comment-list { margin-top: 14px; display: flex; flex-direction: column; gap: 10px; }
    .comment-item { padding: 10px 12px; background: var(--card-bg); border: 1px solid var(--card-border); border-radius: 2px; font-size: 13px; }
    .comment-head { color: var(--muted); font-size: 12px; margin-bottom: 4px; display: flex; justify-content: space-between; }
  </style>
</head>
<body class="${initialTheme === 'light' ? 'theme-light' : (initialTheme === 'black' ? 'theme-black' : '')}">
  <script>
    (function () {
      try {
        var saved = localStorage.getItem('BLOG_BG_THEME');
        if (saved === 'light') {
          document.body.classList.add('theme-light');
        } else if (saved === 'black') {
          document.body.classList.add('theme-black');
        }
      } catch (_e) {}
    })();
  </script>
  <div class="top-nav">
    <a href="/">返回 xiaowan.uk 首页</a>
    <div class="top-right-controls">
      ${tocEnabledByPost ? `<label class="post-toc-slide-toggle" id="postTocToggleWrap" title="打开后在最左侧显示目录">
        <input type="checkbox" id="postTocSwitch" onchange="togglePostOutline(this.checked)" />
        <span class="post-toc-slide-track"></span>
        <span>显示目录</span>
      </label>` : ''}
      <div class="theme-switch" role="group" aria-label="背景切换">
        <button type="button" class="theme-btn active" id="btnDarkGray" onclick="setTheme('darkgray')">深灰</button>
        <button type="button" class="theme-btn" id="btnLight" onclick="setTheme('light')">纯白</button>
        <button type="button" class="theme-btn" id="btnBlack" onclick="setTheme('black')">黑色</button>
      </div>
    </div>
  </div>
  <h1>${escapeHtml(post.title)}</h1>
  <div class="meta">发布时间: ${escapeHtml(post.created_at)} · 阅读: ${Number(post.views || 0)}</div>
  <div class="post-outline-layout" id="postOutlineLayout">
    <aside class="post-outline-sidebar" id="postOutlineSidebar">
      <div class="post-outline-title">目录</div>
      <div id="postOutlineList"></div>
    </aside>
    <div class="post-outline-content" id="postOutlineContent">
  <div class="content">${bodyHtml}</div>

  <section class="box">
    <h2>邮件订阅更新</h2>
    <form class="row" onsubmit="submitSubscribe(event)">
      <input type="email" id="subEmail" placeholder="输入你的邮箱..." required />
      <button type="submit" class="submit-btn">订阅</button>
    </form>
    <div class="msg" id="subMsg"></div>
  </section>

  <section class="box">
    <h2>留言</h2>
    <form onsubmit="submitComment(event)">
      <div class="field-block">
        <label class="field-label" for="cmtAuthor">昵称</label>
        <input type="text" id="cmtAuthor" placeholder="可选" maxlength="32" />
      </div>
      <div class="field-block">
        <label class="field-label" for="cmtEmail">邮箱 *</label>
        <input type="email" id="cmtEmail" placeholder="QQ邮箱可能会被过滤掉" required />
      </div>
      <div class="field-block">
        <label class="field-label" for="cmtContent">想法或问题 *</label>
        <textarea id="cmtContent" placeholder="写下你的想法或问题 (至少 15 个字)..." oninput="updateCmtCount()" required></textarea>
        <div class="hint-line">
          <span id="cmtCharCount">0 / 15 字</span>
        </div>
      </div>
      <button type="submit" class="submit-btn">提交留言</button>
    </form>
    <div class="msg" id="cmtMsg"></div>
    <div class="comment-list" id="commentList"></div>
  </section>
    </div>
  </div>

  <script>
    const POST_ID = ${safePostId};
    const MIN_COMMENT_CHARS = 15;
    const HAS_TOC_MARKER = ${tocEnabledByPost ? 'true' : 'false'};
    let postTocEnabled = false;

    function countChars(str) {
      return [...String(str || '').trim()].length;
    }

    function isForbiddenQqEmail(email) {
      const lower = String(email || '').trim().toLowerCase();
      const atIdx = lower.lastIndexOf('@');
      if (atIdx === -1) return false;
      const domain = lower.slice(atIdx + 1);
      return domain === 'qq.com' || domain.endsWith('.qq.com');
    }

    function isValidEmailFormat(email) {
      return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(email || '').trim());
    }

    function updateCmtCount() {
      const el = document.getElementById('cmtContent');
      const countEl = document.getElementById('cmtCharCount');
      if (!el || !countEl) return;
      const len = countChars(el.value);
      countEl.textContent = len + ' / ' + MIN_COMMENT_CHARS + ' 字';
      countEl.style.color = len >= MIN_COMMENT_CHARS ? '#7aa2f7' : '';
    }

    function getActiveTheme() {
      try {
        const ls = localStorage.getItem('BLOG_BG_THEME');
        if (ls === 'darkgray' || ls === 'light' || ls === 'black') return ls;
      } catch (_e) {}
      const m = document.cookie.match(/(?:^|;\s*)blog_bg_theme=(darkgray|light|black)(?:;|$)/);
      return m ? m[1] : 'darkgray';
    }

    function setTheme(mode) {
      const normalized = (mode === 'light' || mode === 'black') ? mode : 'darkgray';
      document.body.classList.remove('theme-light', 'theme-black');
      if (normalized === 'light') {
        document.body.classList.add('theme-light');
      } else if (normalized === 'black') {
        document.body.classList.add('theme-black');
      }
      document.getElementById('btnDarkGray').classList.toggle('active', normalized === 'darkgray');
      document.getElementById('btnLight').classList.toggle('active', normalized === 'light');
      document.getElementById('btnBlack').classList.toggle('active', normalized === 'black');
      try {
        localStorage.setItem('BLOG_BG_THEME', normalized);
      } catch (_e) {}
      document.cookie = 'blog_bg_theme=' + normalized + '; path=/; max-age=31536000; SameSite=Lax';
    }

    function esc(s) {
      return String(s || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }

    async function submitSubscribe(e) {
      e.preventDefault();
      const emailEl = document.getElementById('subEmail');
      const msgEl = document.getElementById('subMsg');
      const email = emailEl.value.trim();
      const res = await fetch('/api/public/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, author_id: 1 })
      });
      const data = await res.json();
      if (res.ok) {
        emailEl.value = '';
        msgEl.textContent = data.message || '已记录订阅';
      } else {
        msgEl.textContent = data.error || '提交失败';
      }
    }

    async function loadComments() {
      const res = await fetch('/api/public/posts/' + POST_ID + '/comments');
      const data = await res.json();
      const box = document.getElementById('commentList');
      const list = data.comments || [];
      if (!list.length) {
        box.innerHTML = '<div style="color:var(--muted);font-size:12px;">暂无留言</div>';
        return;
      }
      box.innerHTML = list.map((c) => (
        '<div class="comment-item">' +
          '<div class="comment-head"><span><strong>' + esc(c.author) + '</strong></span><span>' + esc(c.created_at || '') + '</span></div>' +
          '<div>' + esc(c.content) + '</div>' +
        '</div>'
      )).join('');
    }

    async function submitComment(e) {
      e.preventDefault();
      const authorEl = document.getElementById('cmtAuthor');
      const emailEl = document.getElementById('cmtEmail');
      const contentEl = document.getElementById('cmtContent');
      const msgEl = document.getElementById('cmtMsg');
      const email = emailEl.value.trim();
      const content = contentEl.value.trim();
      const len = countChars(content);

      if (!email || !isValidEmailFormat(email)) {
        msgEl.textContent = '请填写有效的邮箱地址';
        return;
      }
      if (isForbiddenQqEmail(email)) {
        msgEl.textContent = '请留非 QQ 邮箱 (不接受 qq.com), 否则无法提交留言';
        return;
      }
      if (!content || len < MIN_COMMENT_CHARS) {
        msgEl.textContent = '想法或问题至少需要 ' + MIN_COMMENT_CHARS + ' 个字, 当前 ' + len + ' 个字';
        return;
      }

      const res = await fetch('/api/public/comments', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          post_id: POST_ID,
          author: authorEl.value.trim(),
          email,
          content
        })
      });
      const data = await res.json();
      if (res.ok) {
        emailEl.value = '';
        contentEl.value = '';
        updateCmtCount();
        msgEl.textContent = '留言已提交';
        await loadComments();
      } else {
        msgEl.textContent = data.error || '提交失败';
      }
    }

    function collectPostHeadings() {
      const container = document.querySelector('.content');
      if (!container) return [];
      const hNodes = [...container.querySelectorAll('h1, h2, h3, h4, h5, h6')];
      if (hNodes.length) {
        return hNodes.map((el, idx) => {
          if (!el.id) el.id = 'post-toc-h-' + idx;
          const level = Number(String(el.tagName || 'H2').replace(/^H/i, '')) || 2;
          return {
            id: el.id,
            level,
            text: (el.textContent || '').trim()
          };
        }).filter((h) => h.text);
      }
      const fallbackNodes = [...container.querySelectorAll('li, p')];
      const items = [];
      fallbackNodes.forEach((el, idx) => {
        const raw = (el.textContent || '').trim();
        if (!raw) return;
        const label = raw.length > 28 ? raw.slice(0, 28) + '...' : raw;
        if (!el.id) el.id = 'post-toc-item-' + idx;
        items.push({
          id: el.id,
          level: 2,
          text: label
        });
      });
      return items.slice(0, 12);
    }

    function scrollPostToHeading(id) {
      const target = document.getElementById(id);
      if (!target) return;
      target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function renderPostOutline() {
      const aside = document.getElementById('postOutlineSidebar');
      const listEl = document.getElementById('postOutlineList');
      if (!aside || !listEl) return;
      if (!HAS_TOC_MARKER || !postTocEnabled) {
        aside.classList.remove('visible');
        listEl.innerHTML = '';
        return;
      }
      const headings = collectPostHeadings();
      if (!headings.length) {
        aside.classList.remove('visible');
        listEl.innerHTML = '';
        return;
      }
      const minLevel = Math.min(...headings.map((h) => h.level));
      listEl.innerHTML = headings.map((h) => {
        const indentPx = 6 + Math.max(0, (h.level - minLevel) * 12);
        const safeText = esc(h.text);
        return '<button type="button" class="post-outline-item" style="padding-left:' + indentPx + 'px;" title="' + safeText + '" onclick="scrollPostToHeading(\'' + h.id + '\')">' + safeText + '</button>';
      }).join('');
      aside.classList.add('visible');
    }

    function togglePostOutline(checked) {
      if (!HAS_TOC_MARKER) return;
      postTocEnabled = !!checked;
      const sw = document.getElementById('postTocSwitch');
      if (sw && sw.checked !== postTocEnabled) sw.checked = postTocEnabled;
      renderPostOutline();
    }

    window.renderPostOutline = renderPostOutline;

    setTheme(getActiveTheme());
    updateCmtCount();
    loadComments();
    renderPostOutline();
  </script>
</body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: { 'Content-Type': 'text/html; charset=utf-8' },
  });
}

export default {
  async fetch(request, env) {
    const reqUrl = new URL(request.url);
    if (reqUrl.pathname.startsWith('/api/')) {
      try {
        return await handleApi(request, env, reqUrl);
      } catch (err) {
        return jsonResponse({ error: err.message || 'Server Error' }, 500);
      }
    }
    const postPageMatch = reqUrl.pathname.match(/^\/post\/(\d+)$/);
    if (request.method === 'GET' && postPageMatch) {
      return renderPublicPostPage(request, env, postPageMatch[1]);
    }
    return env.ASSETS.fetch(request);
  },
};