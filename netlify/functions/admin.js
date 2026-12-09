const { sb, json, fail, handle, crypto, products, getSettings, getReviews, saveReviews, buildUpiQr, hashPw, calcSubPrice, normalizeCategories } = require('./_lib');

const SECRET = process.env.ADMIN_TOKEN_SECRET;
const PASS = process.env.ADMIN_PASSWORD;
const sign = (p) => crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
const h = (s) => crypto.createHash('sha256').update(String(s)).digest();
const mkRef = (prefix = 'NFS') =>
  prefix + Array.from(crypto.randomBytes(5), b => 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[b % 32]).join('');
const clean = (s, n) => String(s || '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, n);

const OS = ['Pending', 'Confirmed', 'Preparing', 'Ready', 'Completed', 'Cancelled'];
const PS = ['Pending', 'Paid', 'Failed', 'Refunded'];
const SS = ['Pending Activation', 'Active', 'Paused', 'Completed', 'Cancelled'];

function authed(e) {
  const t = (e.headers.authorization || '').replace('Bearer ', '');
  const [exp, sig] = t.split('.');
  if (!sig || +exp < Date.now()) return false;
  const a = Buffer.from(sign(exp));
  const b = Buffer.from(sig);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function restock(items) {
  for (const l of items || []) {
    const k = encodeURIComponent(l.id);
    const p = ((await sb(`nf_products?id=eq.${k}&select=stock`)).data || [])[0];
    if (p && p.stock != null) {
      await sb(`nf_products?id=eq.${k}`, { method: 'PATCH', body: JSON.stringify({ stock: p.stock + l.qty }) });
    }
  }
}

exports.handler = handle(async (e) => {
  if (!SECRET || !PASS || SECRET.length < 16) throw new Error('Admin environment variables are not configured.');
  if (e.httpMethod !== 'POST') return json(405, { error: 'Method not allowed' });
  const b = JSON.parse(e.body || '{}');

  if (b.action === 'login') {
    await new Promise(r => setTimeout(r, 350));
    if (!crypto.timingSafeEqual(h(b.password), h(PASS))) return json(401, { error: 'Incorrect admin password.' });
    const exp = String(Date.now() + 7 * 864e5); // 7-day admin session
    return json(200, { token: exp + '.' + sign(exp) });
  }

  if (!authed(e)) return json(401, { error: 'Session expired. Please sign in again.' });

  // --- LIVE DASHBOARD STATS ---
  if (b.action === 'stats') {
    const [ordRes, subRes] = await Promise.all([
      sb('nf_orders?select=id,created_at,payment_status,order_status,total,final_amount&order=created_at.desc&limit=1000'),
      sb('nf_subscriptions?select=id,created_at,status,payment_status,net_amount,order_ref&order=created_at.desc&limit=1000')
    ]);
    const orders = Array.isArray(ordRes.data) ? ordRes.data : [];
    const subs = Array.isArray(subRes.data) ? subRes.data : [];
    const todayIst = new Date(Date.now() + 5.5 * 3600e3).toISOString().slice(0, 10);

    const toIstDate = (iso) => {
      const ts = Date.parse(iso);
      return Number.isFinite(ts) ? new Date(ts + 5.5 * 3600e3).toISOString().slice(0, 10) : '';
    };

    const todayOrders = orders.filter(o => o.order_status !== 'Cancelled' && toIstDate(o.created_at) === todayIst).length;
    const walkinSubs = subs.filter(s => String(s.order_ref || '').startsWith('WALKIN'));

    const pendingOrders = orders.filter(o => o.payment_status === 'Pending' && o.order_status !== 'Cancelled').length;
    const pendingWalkinSubs = walkinSubs.filter(s => s.payment_status === 'Pending' && s.status !== 'Cancelled').length;
    const pendingPayments = pendingOrders + pendingWalkinSubs;

    const activeSubs = subs.filter(s => s.status === 'Active').length;

    const paidOrdersRev = orders
      .filter(o => o.payment_status === 'Paid')
      .reduce((sum, o) => sum + Number(o.final_amount ?? o.total ?? 0), 0);
    const paidWalkinRev = walkinSubs
      .filter(s => s.payment_status === 'Paid')
      .reduce((sum, s) => sum + Number(s.net_amount ?? 0), 0);
    const totalRevenue = Math.round((paidOrdersRev + paidWalkinRev) * 100) / 100;

    return json(200, { todayOrders, pendingPayments, activeSubs, totalRevenue });
  }

  // --- ORDERS ---
  if (b.action === 'list') {
    const q = String(b.q || '').replace(/[^A-Za-z0-9 ]/g, '').trim().slice(0, 30);
    const f = q ? `&or=(ref.ilike.*${encodeURIComponent(q)}*,mobile.ilike.*${encodeURIComponent(q)}*,name.ilike.*${encodeURIComponent(q)}*)` : '';
    const r = await sb(`nf_orders?select=*&order=created_at.desc&limit=100${f}`);
    return json(200, Array.isArray(r.data) ? r.data : []);
  }

  if (b.action === 'update') {
    if (!/^[0-9a-f-]{36}$/.test(b.id || '')) throw fail('Invalid order.');
    const cur = (await sb(`nf_orders?id=eq.${b.id}&select=*`)).data?.[0];
    if (!cur) throw fail('Order not found.');
    const patch = {};
    const log = [];

    if (b.order_status && b.order_status !== cur.order_status) {
      if (!OS.includes(b.order_status)) throw fail('Invalid order status.');
      patch.order_status = b.order_status;
      log.push(`Order: ${cur.order_status} → ${b.order_status}`);
    }
    if (b.payment_status && b.payment_status !== cur.payment_status) {
      if (!PS.includes(b.payment_status)) throw fail('Invalid payment status.');
      patch.payment_status = b.payment_status;
      log.push(`Payment: ${cur.payment_status} → ${b.payment_status}`);
    }
    if (typeof b.utr === 'string' && b.utr.trim() !== (cur.utr || '')) {
      patch.utr = b.utr.trim().slice(0, 60) || null;
      log.push('UTR updated');
    }
    if (b.final_amount !== undefined) {
      const v = b.final_amount === '' || b.final_amount === null ? null : Number(b.final_amount);
      if (v !== null && !(v >= 0 && v <= 500000)) throw fail('Invalid amount.');
      if (v !== (cur.final_amount == null ? null : +cur.final_amount)) {
        patch.final_amount = v;
        log.push(v === null ? 'Final amount cleared' : `Final amount set to ₹${v}`);
      }
    }

    if (!log.length) return json(200, cur);
    patch.history = [...(cur.history || []), ...log.map(event => ({ at: new Date().toISOString(), event }))];
    if (patch.order_status === 'Cancelled' && cur.order_status !== 'Cancelled') {
      await restock(cur.items);
      patch.history.push({ at: new Date().toISOString(), event: 'Stock returned' });
    }

    const r = await sb(`nf_orders?id=eq.${b.id}`, { method: 'PATCH', body: JSON.stringify(patch) });

    // If payment is marked Paid, automatically activate linked pending subscriptions!
    if (patch.payment_status === 'Paid') {
      await sb(`nf_subscriptions?order_ref=eq.${encodeURIComponent(cur.ref)}&status=eq.Pending%20Activation`, {
        method: 'PATCH',
        body: JSON.stringify({ payment_status: 'Paid', status: 'Active' })
      });
    }

    return json(200, r.data[0]);
  }

  if (b.action === 'order_delete') {
    if (!/^[0-9a-f-]{36}$/.test(b.id || '')) throw fail('Invalid order.');
    const cur = ((await sb(`nf_orders?id=eq.${b.id}&select=items,order_status`)).data || [])[0];
    if (!cur) throw fail('Order not found.');
    if (['Pending', 'Confirmed', 'Preparing'].includes(cur.order_status)) await restock(cur.items);
    await sb(`nf_orders?id=eq.${b.id}`, { method: 'DELETE' });
    return json(200, { ok: true });
  }

  // --- 30-DAY SUBSCRIPTION TRACKER ---
  if (b.action === 'subscriptions') {
    const q = String(b.q || '').replace(/[^A-Za-z0-9 ]/g, '').trim().slice(0, 30);
    const f = q ? `&or=(ref.ilike.*${encodeURIComponent(q)}*,mobile.ilike.*${encodeURIComponent(q)}*,customer_name.ilike.*${encodeURIComponent(q)}*)` : '';
    const r = await sb(`nf_subscriptions?select=*&order=created_at.desc&limit=150${f}`);
    return json(200, Array.isArray(r.data) ? r.data : []);
  }

  if (b.action === 'sub_create') {
    const customer_name = clean(b.customer_name, 80);
    const mobile = clean(b.mobile, 10).replace(/\D/g, '');
    const product_id = clean(b.product_id, 60);
    if (customer_name.length < 2) throw fail('Enter customer full name.');
    if (!/^[6-9]\d{9}$/.test(mobile)) throw fail('Enter a valid 10-digit mobile number.');

    const allProds = await products(true);
    const p = allProds.find(x => x.id === product_id);
    if (!p) throw fail('Selected product not found.');

    const total_days = Math.max(1, Math.min(365, Math.floor(Number(b.total_days) || 30)));
    const discount_pct = Math.max(0, Math.min(80, Number(b.discount_pct ?? 10)));
    const payment_method = b.payment_method === 'online' ? 'online' : 'stall';
    const payment_status = PS.includes(b.payment_status) ? b.payment_status : 'Paid';
    const status = payment_status === 'Paid' ? 'Active' : 'Pending Activation';

    const calc = calcSubPrice(Number(p.price), total_days, discount_pct);
    const existingCust = ((await sb(`nf_customers?mobile=eq.${mobile}&select=id`)).data || [])[0];

    const subRow = {
      ref: mkRef('NFS'),
      order_ref: 'WALKIN-' + mkRef('').slice(0, 5),
      customer_id: existingCust ? existingCust.id : null,
      customer_name,
      mobile,
      product_id: p.id,
      product_name: p.name,
      unit_price: Number(p.price),
      total_days,
      discount_pct,
      gross_amount: calc.gross,
      discount_amount: calc.discount,
      net_amount: calc.net,
      payment_method,
      payment_status,
      status,
      days_log: []
    };

    const r = await sb('nf_subscriptions', { method: 'POST', body: JSON.stringify(subRow) });
    if (!Array.isArray(r.data) || !r.data[0]) throw new Error('Subscription create failed ' + r.status + ' ' + JSON.stringify(r.data));
    return json(200, r.data[0]);
  }

  if (b.action === 'sub_delete') {
    if (!/^[0-9a-f-]{36}$/.test(b.id || '')) throw fail('Invalid subscription.');
    const cur = ((await sb(`nf_subscriptions?id=eq.${b.id}&select=id`)).data || [])[0];
    if (!cur) throw fail('Subscription not found.');
    await sb(`nf_subscriptions?id=eq.${b.id}`, { method: 'DELETE' });
    return json(200, { ok: true });
  }

  if (b.action === 'sub_mark_day') {
    if (!/^[0-9a-f-]{36}$/.test(b.id || '')) throw fail('Invalid subscription.');
    const cur = ((await sb(`nf_subscriptions?id=eq.${b.id}&select=*`)).data || [])[0];
    if (!cur) throw fail('Subscription not found.');

    const totalDays = Number(cur.total_days) || 30;
    let log = Array.isArray(cur.days_log) ? [...cur.days_log] : [];
    const todayStr = new Date(Date.now() + 5.5 * 3600e3).toISOString().slice(0, 10); // IST date

    if (b.mode === 'next') {
      const usedSet = new Set(log.filter(x => x.status === 'served').map(x => Number(x.day)));
      let nextDay = 1;
      while (nextDay <= totalDays && usedSet.has(nextDay)) nextDay++;
      if (nextDay > totalDays) throw fail(`All ${totalDays} days are already served!`);
      log = log.filter(x => Number(x.day) !== nextDay);
      log.push({ day: nextDay, date: b.date || todayStr, status: 'served', note: String(b.note || '').slice(0, 120) });
    } else {
      const day = Math.floor(Number(b.day));
      if (!(day >= 1 && day <= totalDays)) throw fail(`Day must be between 1 and ${totalDays}.`);
      const st = b.day_status || 'served'; // 'served', 'skipped', or 'clear'
      log = log.filter(x => Number(x.day) !== day);
      if (st === 'served' || st === 'skipped') {
        log.push({ day, date: b.date || todayStr, status: st, note: String(b.note || '').slice(0, 120) });
      }
    }

    log.sort((a, b) => a.day - b.day);
    const servedCount = log.filter(x => x.status === 'served').length;
    const patch = { days_log: log };
    if (servedCount >= totalDays) patch.status = 'Completed';
    else if (cur.status === 'Pending Activation' && servedCount > 0) patch.status = 'Active';

    const r = await sb(`nf_subscriptions?id=eq.${b.id}`, { method: 'PATCH', body: JSON.stringify(patch) });
    return json(200, r.data[0]);
  }

  if (b.action === 'sub_update') {
    if (!/^[0-9a-f-]{36}$/.test(b.id || '')) throw fail('Invalid subscription.');
    const patch = {};
    if (b.status) {
      if (!SS.includes(b.status)) throw fail('Invalid subscription status.');
      patch.status = b.status;
    }
    if (b.payment_status) {
      if (!PS.includes(b.payment_status)) throw fail('Invalid payment status.');
      patch.payment_status = b.payment_status;
    }
    if (!Object.keys(patch).length) throw fail('Nothing to update.');
    const r = await sb(`nf_subscriptions?id=eq.${b.id}`, { method: 'PATCH', body: JSON.stringify(patch) });
    return json(200, r.data[0]);
  }

  // --- STORE, BRANDING, OFFERS, CATEGORIES & UPI SETTINGS ---
  if (b.action === 'settings_get') {
    const s = await getSettings();
    const previewQr = s.upi_id ? await buildUpiQr(s.upi_id, s.upi_name, 100, `${s.brand_name} Test`) : null;
    return json(200, { settings: s, previewQr });
  }

  if (b.action === 'settings_save') {
    const cur = await getSettings();
    const s = b.settings || {};
    const next = { ...cur };

    // Partial-safe updates so saving offers/categories never wipes UPI or branding
    if ('brand_name' in s) {
      const bn = clean(s.brand_name, 80);
      if (bn.length < 2) throw fail('Enter a valid website / brand name.');
      next.brand_name = bn;
    }
    if ('tagline' in s) {
      next.tagline = clean(s.tagline, 120);
    }
    if ('logo_url' in s) {
      const lu = String(s.logo_url || '').trim().slice(0, 500);
      if (lu && !/^(https?:\/\/|\/)[^\s]{1,500}$/.test(lu)) throw fail('Logo URL must start with https:// or /');
      next.logo_url = lu || '/logo.jpg';
    }
    if ('upi_id' in s) {
      const upi_id = String(s.upi_id || '').trim().slice(0, 100);
      if (upi_id && !/^[\w.\-]{2,}@[a-zA-Z0-9.\-]{2,}$/.test(upi_id)) {
        throw fail('Enter a valid UPI ID (e.g. yourname@okicici or 8209440195@ybl).');
      }
      next.upi_id = upi_id;
    }
    if ('upi_name' in s) {
      next.upi_name = clean(s.upi_name, 80) || next.brand_name || 'Nutri Fruitips';
    }
    if ('stall_address' in s) {
      next.stall_address = clean(s.stall_address, 200);
    }
    if ('instagram' in s) {
      next.instagram = clean(s.instagram, 60);
    }
    if ('phones' in s) {
      next.phones = Array.isArray(s.phones) ? s.phones.map(p => clean(p, 25)).filter(Boolean).slice(0, 4) : cur.phones;
    }
    if ('offers' in s) {
      if (!Array.isArray(s.offers)) throw fail('Invalid offers list.');
      next.offers = s.offers.slice(0, 20).map((o, idx) => ({
        id: clean(o.id, 60) || ('offer-' + Date.now() + '-' + idx),
        badge: clean(o.badge, 60),
        title: clean(o.title, 120) || 'Special Offer',
        desc: clean(o.desc, 260),
        cta: clean(o.cta, 40) || 'Order Now',
        theme: o.theme === 'gold' ? 'gold' : 'green',
        active: o.active !== false,
        action_type: o.action_type === 'redirect' ? 'redirect' : 'popup',
        popup_message: clean(o.popup_message, 400),
        popup_product_ids: Array.isArray(o.popup_product_ids) ? o.popup_product_ids.map(x => clean(x, 60)).filter(Boolean).slice(0, 20) : [],
        popup_show_single: o.popup_show_single !== false,
        popup_show_30d: o.popup_show_30d !== false,
        redirect_target: clean(o.redirect_target, 300) || 'section:menu'
      }));
    }
    if ('categories' in s) {
      if (!Array.isArray(s.categories)) throw fail('Invalid categories list.');
      const cleaned = s.categories.slice(0, 30).map((c, idx) => {
        const name = clean(c.name, 60);
        if (name.length < 1) throw fail('Every category must have a name.');
        const img = String(c.image || '').trim().slice(0, 500);
        if (img && !/^(https?:\/\/|\/)[^\s]{1,500}$/.test(img)) throw fail(`Invalid cover photo URL for ${name}.`);
        return {
          id: clean(c.id, 60) || ('cat-' + Date.now() + '-' + idx),
          name,
          short_label: clean(c.short_label, 30) || name.replace(/^Nutri\s+/i, ''),
          description: clean(c.description, 220),
          icon: clean(c.icon, 8) || '🍃',
          image: img,
          active: c.active !== false,
          sort: idx + 1
        };
      });
      next.categories = cleaned;
      const imgMap = {};
      cleaned.forEach(c => { if (c.image) imgMap[c.name] = c.image; });
      next.category_images = imgMap;
    } else if ('category_images' in s && s.category_images && typeof s.category_images === 'object') {
      const imgMap = {};
      for (const [k, v] of Object.entries(s.category_images)) {
        const url = String(v || '').trim().slice(0, 500);
        if (url && /^(https?:\/\/|\/)[^\s]{1,500}$/.test(url)) imgMap[clean(k, 60)] = url;
      }
      next.category_images = imgMap;
      next.categories = normalizeCategories(next.categories, imgMap).map(c => ({
        ...c,
        image: imgMap[c.name] || ''
      }));
    }

    // If categories were renamed, optionally update linked products' category names
    if (b.rename_map && typeof b.rename_map === 'object') {
      const entries = Object.entries(b.rename_map).filter(([oldN, newN]) => oldN && newN && oldN !== newN);
      if (entries.length) {
        const allP = await sb('nf_products?select=id,data');
        for (const row of (Array.isArray(allP.data) ? allP.data : [])) {
          const curCat = row.data && row.data.category;
          const match = entries.find(([oldN]) => oldN === curCat);
          if (match) {
            await sb(`nf_products?id=eq.${encodeURIComponent(row.id)}`, {
              method: 'PATCH',
              body: JSON.stringify({ data: { ...row.data, category: match[1] } })
            });
          }
        }
      }
    }

    const saveRes = await sb('nf_settings?on_conflict=key', {
      method: 'POST',
      headers: { Prefer: 'resolution=merge-duplicates,return=representation' },
      body: JSON.stringify({ key: 'store', value: next, updated_at: new Date().toISOString() })
    });
    if (saveRes.status >= 400) throw new Error('Settings save failed: ' + JSON.stringify(saveRes.data));

    const previewQr = next.upi_id ? await buildUpiQr(next.upi_id, next.upi_name, 100, `${next.brand_name} Test`) : null;
    return json(200, { settings: next, previewQr });
  }

  // --- PRODUCTS & IMAGE UPLOAD ---
  if (b.action === 'products') return json(200, await products(true));

  if (b.action === 'upload_image') {
    const ext = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp' }[b.type];
    if (!ext) throw fail('Use a JPG, PNG or WebP image.');
    const buf = Buffer.from(String(b.data || ''), 'base64');
    if (!buf.length || buf.length > 4e6) throw fail('Image must be under 4 MB.');
    const name = crypto.randomBytes(10).toString('hex') + '.' + ext;
    const K = process.env.SUPABASE_SERVICE_ROLE_KEY;
    const U = process.env.SUPABASE_URL;
    const r = await fetch(`${U}/storage/v1/object/product-images/${name}`, {
      method: 'POST',
      headers: { apikey: K, Authorization: `Bearer ${K}`, 'content-type': b.type },
      body: buf
    });
    if (!r.ok) throw new Error('Upload failed ' + r.status + ' ' + await r.text());
    return json(200, { url: `${U}/storage/v1/object/public/product-images/${name}` });
  }

  if (b.action === 'product_quick') {
    if (!/^[a-z0-9-]{3,60}$/.test(b.id || '')) throw fail('Invalid product.');
    const patch = {};
    if ('stock' in b) {
      const v = b.stock === null || b.stock === '' ? null : Number(b.stock);
      if (v !== null && !(Number.isInteger(v) && v >= 0 && v <= 100000)) throw fail('Stock must be a whole number or blank.');
      patch.stock = v;
    }
    if ('active' in b) patch.active = !!b.active;
    if (!Object.keys(patch).length) throw fail('Nothing to update.');
    const r = await sb(`nf_products?id=eq.${b.id}`, { method: 'PATCH', body: JSON.stringify(patch) });
    return json(200, (r.data || [])[0] || {});
  }

  if (b.action === 'product_save') {
    const d = b.product || {};
    if (!/^[a-z0-9-]{3,60}$/.test(d.id || '')) throw fail('ID: 3-60 lowercase letters, numbers or dashes.');
    const name = clean(d.name, 120);
    const price = Number(d.price);
    if (name.length < 2) throw fail('Enter a product name.');
    if (!(price > 0 && price <= 50000)) throw fail('Enter a valid price.');

    const sub_days = Math.max(1, Math.min(365, Math.floor(Number(d.sub_days) || 30)));
    const sub_discount_pct = Math.max(0, Math.min(80, Number(d.sub_discount_pct ?? 10)));
    const stock = d.stock === null || d.stock === '' || d.stock === undefined ? null : Number(d.stock);
    if (stock !== null && !(Number.isInteger(stock) && stock >= 0 && stock <= 100000)) throw fail('Invalid stock count.');
    const images = (Array.isArray(d.images) ? d.images : []).map(i => String(i).trim()).filter(Boolean).slice(0, 6);
    if (images.some(i => !/^(https?:\/\/|\/)[^\s]{1,500}$/.test(i))) throw fail('Image URLs must start with https:// or /');

    const specs = {};
    for (const [k, v] of Object.entries(d.specs || {}).slice(0, 20)) {
      if (String(k).trim()) specs[clean(k, 60)] = clean(v, 160);
    }

    const data = {
      name,
      category: clean(d.category, 60) || 'Others',
      description: clean(d.description, 1000),
      price,
      sub_enabled: d.sub_enabled !== false,
      sub_days,
      sub_discount_pct,
      images,
      specs,
      featured: !!d.featured,
      bestseller: !!d.bestseller
    };

    const r = await sb('nf_products?on_conflict=id', {
      method: 'POST',
      headers: { Prefer: 'resolution=merge-duplicates,return=representation' },
      body: JSON.stringify({ id: d.id, data, stock, active: d.active !== false, sort: Number(d.sort) || 100 })
    });
    if (!Array.isArray(r.data)) throw new Error('Save failed ' + r.status);
    return json(200, r.data[0]);
  }

  if (b.action === 'product_delete') {
    if (!/^[a-z0-9-]{3,60}$/.test(b.id || '')) throw fail('Invalid product.');
    await sb(`nf_products?id=eq.${b.id}`, { method: 'DELETE' });
    return json(200, { ok: true });
  }

  // --- CUSTOMERS ---
  if (b.action === 'customers') {
    const q = String(b.q || '').replace(/[^A-Za-z0-9 ]/g, '').trim().slice(0, 20);
    const f = q ? `&or=(name.ilike.*${encodeURIComponent(q)}*,mobile.ilike.*${encodeURIComponent(q)}*)` : '';
    return json(200, (await sb(`nf_customers?select=id,name,mobile,created_at&order=created_at.desc&limit=100${f}`)).data || []);
  }

  if (b.action === 'customer_reset') {
    if (!/^[0-9a-f-]{36}$/.test(b.id || '')) throw fail('Invalid customer.');
    if (typeof b.password !== 'string' || b.password.length < 6) throw fail('Password must be at least 6 characters.');
    const { salt, hash } = hashPw(b.password);
    await sb(`nf_customers?id=eq.${b.id}`, { method: 'PATCH', body: JSON.stringify({ pass_salt: salt, pass_hash: hash }) });
    return json(200, { ok: true });
  }

  if (b.action === 'customer_delete') {
    if (!/^[0-9a-f-]{36}$/.test(b.id || '')) throw fail('Invalid customer.');
    await sb(`nf_customers?id=eq.${b.id}`, { method: 'DELETE' });
    return json(200, { ok: true });
  }

  // --- CUSTOMER RATINGS & REVIEWS ---
  if (b.action === 'reviews_list') {
    const reviews = await getReviews();
    return json(200, { reviews });
  }

  if (b.action === 'review_toggle') {
    const id = clean(b.id, 80);
    if (!id) throw fail('Invalid review ID.');
    const reviews = await getReviews();
    const idx = reviews.findIndex(r => r.id === id);
    if (idx < 0) throw fail('Review not found.');
    reviews[idx] = { ...reviews[idx], hidden: !reviews[idx].hidden };
    await saveReviews(reviews);
    return json(200, { ok: true, reviews });
  }

  if (b.action === 'review_delete') {
    const id = clean(b.id, 80);
    if (!id) throw fail('Invalid review ID.');
    const reviews = await getReviews();
    const next = reviews.filter(r => r.id !== id);
    await saveReviews(next);
    return json(200, { ok: true, reviews: next });
  }

  throw fail('Unknown action');
});
