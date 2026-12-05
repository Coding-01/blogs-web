// Cloudflare Pages Functions 后端接口 (零外部依赖, 原生 Web Crypto 生成 R2 预签名 URL)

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

export async function onRequest(context) {
  const { request, env } = context;
  const reqUrl = new URL(request.url);
  const path = reqUrl.pathname;
  const method = request.method;
  const userId = 1; // 初期单用户(user_id=1), 后期开启多用户时从会话/JWT解析

  try {
    // 1. 前台公开文章列表
    if (method === 'GET' && path === '/api/public/posts') {
      const uid = reqUrl.searchParams.get('uid') || '1';
      const cat = reqUrl.searchParams.get('cat');
      let sql = `SELECT id, title, post_type, category_id, created_at, substr(content_md, 1, 200) AS summary
                 FROM posts WHERE user_id = ? AND status = 'published'`;
      const binds = [uid];
      if (cat && cat !== '0') {
        sql += ` AND category_id = ?`;
        binds.push(cat);
      }
      sql += ` ORDER BY id DESC LIMIT 50`;
      const { results } = await env.DB.prepare(sql).bind(...binds).all();
      return jsonResponse({ posts: results }, 200, { 'Cache-Control': 'public, max-age=300' });
    }

    // 2. 前台公开单篇详情
    const pubPostMatch = path.match(/^\/api\/public\/posts\/(\d+)$/);
    if (method === 'GET' && pubPostMatch) {
      const post = await env.DB.prepare(
        `SELECT * FROM posts WHERE id = ? AND status = 'published'`
      ).bind(pubPostMatch[1]).first();
      if (!post) return jsonResponse({ error: 'Not found' }, 404);
      return jsonResponse({ post }, 200, { 'Cache-Control': 'public, max-age=3600' });
    }

    // 3. 前台公开分类列表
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

    // 4. 前台邮箱订阅
    if (method === 'POST' && path === '/api/public/subscribe') {
      const { email, author_id = 1 } = await request.json();
      if (!email || !email.includes('@')) return jsonResponse({ error: '邮箱格式无效' }, 400);
      await env.DB.prepare(
        `INSERT OR IGNORE INTO subscribers (author_id, email) VALUES (?, ?)`
      ).bind(author_id, email.trim()).run();
      return jsonResponse({ success: true, message: '订阅成功' });
    }

    // 5. 后台初始化独立草稿 ID (确保截图存入专属目录)
    if (method === 'POST' && path === '/api/admin/posts/init') {
      const row = await env.DB.prepare(
        `INSERT INTO posts (user_id, title, content_md, status) VALUES (?, '无标题草稿', '', 'draft') RETURNING id`
      ).bind(userId).first();
      return jsonResponse({ id: row.id });
    }

    // 6. 后台保存或发布文章
    if (method === 'POST' && path === '/api/admin/posts/save') {
      const { id, title, content_md, category_id, post_type, status } = await request.json();
      if (id) {
        await env.DB.prepare(
          `UPDATE posts SET title = ?, content_md = ?, category_id = ?, post_type = ?, status = ?, updated_at = CURRENT_TIMESTAMP
           WHERE id = ? AND user_id = ?`
        ).bind(title, content_md, category_id || 1, post_type || 'essay', status || 'published', id, userId).run();
        return jsonResponse({ success: true, id });
      }
      const row = await env.DB.prepare(
        `INSERT INTO posts (user_id, title, content_md, category_id, post_type, status) VALUES (?, ?, ?, ?, ?, ?) RETURNING id`
      ).bind(userId, title, content_md, category_id || 1, post_type || 'essay', status || 'published').first();
      return jsonResponse({ success: true, id: row.id });
    }

    // 7. 后台文章列表
    if (method === 'GET' && path === '/api/admin/posts') {
      const status = reqUrl.searchParams.get('status') || 'all';
      let sql = `SELECT p.id, p.title, p.status, p.post_type, p.created_at, c.name AS category_name
                 FROM posts p LEFT JOIN categories c ON p.category_id = c.id WHERE p.user_id = ?`;
      const binds = [userId];
      if (status !== 'all') {
        sql += ` AND p.status = ?`;
        binds.push(status);
      }
      sql += ` ORDER BY p.updated_at DESC`;
      const { results } = await env.DB.prepare(sql).bind(...binds).all();
      return jsonResponse({ posts: results });
    }

    // 8. 后台读取单篇文章
    const adminPostMatch = path.match(/^\/api\/admin\/posts\/(\d+)$/);
    if (method === 'GET' && adminPostMatch) {
      const post = await env.DB.prepare(
        `SELECT * FROM posts WHERE id = ? AND user_id = ?`
      ).bind(adminPostMatch[1], userId).first();
      return jsonResponse({ post });
    }

    // 9. 后台移入回收站或彻底删除 (同步清理该文档 R2 独立目录下的截图)
    if (method === 'DELETE' && adminPostMatch) {
      const postId = adminPostMatch[1];
      const hard = reqUrl.searchParams.get('hard') === 'true';
      if (!hard) {
        await env.DB.prepare(
          `UPDATE posts SET status = 'trash' WHERE id = ? AND user_id = ?`
        ).bind(postId, userId).run();
        return jsonResponse({ success: true });
      }
      const { results } = await env.DB.prepare(
        `SELECT r2_key FROM post_media WHERE post_id = ? AND user_id = ?`
      ).bind(postId, userId).all();
      for (const item of results) {
        await env.BUCKET.delete(item.r2_key);
      }
      await env.DB.prepare(`DELETE FROM post_media WHERE post_id = ? AND user_id = ?`).bind(postId, userId).run();
      await env.DB.prepare(`DELETE FROM posts WHERE id = ? AND user_id = ?`).bind(postId, userId).run();
      return jsonResponse({ success: true });
    }

    // 10. 后台新建分类
    if (method === 'POST' && path === '/api/admin/categories') {
      const { name } = await request.json();
      const cat = await env.DB.prepare(
        `INSERT INTO categories (user_id, name) VALUES (?, ?) RETURNING id, name`
      ).bind(userId, name).first();
      return jsonResponse({ category: cat });
    }

    // 11. 后台生成 R2 预签名直传地址 (按 u{userId}/post_{postId}/ 独立存储)
    if (method === 'POST' && path === '/api/admin/upload-url') {
      const { post_id, ext = 'webp' } = await request.json();
      if (!post_id) return jsonResponse({ error: '缺少 post_id' }, 400);

      const r2Key = `u${userId}/post_${post_id}/${Date.now()}.${ext}`;
      const publicDomain = (env.R2_PUBLIC_DOMAIN || '').replace(/\/+$/, '');
      const publicUrl = `${publicDomain}/${r2Key}`;
      const bucketName = env.R2_BUCKET_NAME || 'blog-media';

      const uploadUrl = await createPresignedPutUrl({
        endpoint: env.R2_ENDPOINT,
        bucket: bucketName,
        key: r2Key,
        accessKeyId: env.R2_ACCESS_KEY_ID,
        secretKey: env.R2_SECRET_ACCESS_KEY,
      });

      await env.DB.prepare(
        `INSERT INTO post_media (user_id, post_id, r2_key, public_url) VALUES (?, ?, ?, ?)`
      ).bind(userId, post_id, r2Key, publicUrl).run();

      return jsonResponse({ uploadUrl, publicUrl, r2Key });
    }

    return jsonResponse({ error: 'Not Found' }, 404);
  } catch (err) {
    return jsonResponse({ error: err.message || 'Server Error' }, 500);
  }
}