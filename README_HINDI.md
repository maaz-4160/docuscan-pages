# DocuScan – Cloudflare Pages + Firebase Production Package

## Pehle yeh samjhein

- Firebase project `duescan-df67e` hi Auth aur Realtime Database backend hai.
- Cloudflare Pages static website, Admin Panel aur User Panel host karta hai.
- `functions/api/[[path]].js` secure API routes chalata hai: `account`, `admin`, `redeem`, `usage`, `payment-submit`, `fast-ocr` aur `health`.
- Firebase Web config ka `apiKey` browser mein rehna normal hai; Service Account private key aur OCR provider key browser mein nahi jaati.
- Package live credentials ke bina end-to-end production tested nahi ho sakta. Neeche ke live checks aapko karne honge.

## 0. Backup – zaroori

1. Firebase Console → Realtime Database → Data → Export JSON karke backup rakhein.
2. Firebase Console → Realtime Database → Rules ka current JSON alag save karein.
3. Existing Netlify site aur environment variables ko abhi delete/disable na karein.
4. Current production site ka ZIP/backup apne paas rakhein.

## 1. Cloudflare account aur project

1. Cloudflare Dashboard kholein → Workers & Pages → Create → Pages.
2. Project ko `docuscan-pages` naam dein. Agar Direct Upload wizard Pages Functions support na de, to CLI method use karein (recommended).
3. Apne computer par Node.js LTS install karein.
4. Is ZIP ko extract karein; terminal/PowerShell mein extracted folder kholein.
5. Commands chalayein:

```bash
npm install
npx wrangler login
npx wrangler pages project create docuscan-pages
npm run deploy
```

Agar project pehle se create ho gaya ho to `pages project create` dobara na chalayein; seedha `npm run deploy` karein.

6. Deploy hone ke baad Cloudflare Pages ka `https://....pages.dev` URL note karein.
7. `https://YOUR-PAGES-URL/api/health` kholkar JSON mein `ok: true` verify karein.

## 2. Firebase Service Account ko Cloudflare Secret banana

1. Firebase Console → Project Settings → Service Accounts → Generate new private key.
2. JSON file ko private rakhein; ise GitHub, website folder, ya chat mein upload na karein.
3. Google Cloud Console → IAM mein us service-account email ko `Firebase Realtime Database Admin` role (`roles/firebasedatabase.admin`) dein, agar role pehle se assigned na ho.
4. Terminal mein package folder ke andar command chalayein:

```bash
npx wrangler pages secret put FIREBASE_SERVICE_ACCOUNT_JSON --project-name docuscan-pages
```

5. Prompt aane par poori service-account JSON file ka content paste karein. Secret save hone ke baad terminal history mein JSON na rakhein; command prompt input use karein.
6. OCR.Space key ke liye:

```bash
npx wrangler pages secret put OCR_API_KEY --project-name docuscan-pages
```

   Ismein OCR.Space API key paste karein. Key ko `index.html`, AdminPanel.html, `.env`, ya GitHub mein na likhein.
7. Secret update ke baad dobara deploy karein:

```bash
npm run deploy
```

Cloudflare Dashboard → Workers & Pages → docuscan-pages → Settings → Variables and Secrets mein Production environment ke Secret names verify karein. Secret values display nahi hongi.

## 3. Firebase Security Rules – bahut dhyan se

Is ZIP ka `database.rules.json` user ko apna PRO/payment fields badalne se rokne ke liye broad `users` write permission hataata hai. Isse kuch purane client-side writes block ho sakte hain. Pehle backup zaroor rakhein.

1. Firebase CLI install/login karein:

```bash
npm install -g firebase-tools
firebase login
```

2. Package folder ke andar rules deploy karein:

```bash
firebase deploy --only database --project duescan-df67e
```

3. Deploy ke turant baad User aur Admin panel test karein. Agar koi legitimate profile field write block ho, bina jaanch rules ko wide-open na karein; exact field ke liye narrow rule add karein.

Admin account ke liye `admins/ADMIN_UID = true` Realtime Database mein pehle se hona chahiye. Admin UID Firebase Authentication → Users se lein. Admin node ko public/client write permission kabhi na dein.

## 4. Chat Support fix

- User panel ab `messages/{uid}` ke realtime listener se `chats` padhta hai; pehle UI `loadChatMessages()` call karti thi lekin matching function missing tha.
- Admin aur user same path `messages/{uid}/chats/{timestamp}` use karte hain.
- Admin reply par `unreadByUser=true`; user panel chat kholne par false karta hai.
- User message par `unreadByAdmin=true`; Admin chat kholne par false karta hai.
- Message text DOM `textContent` se render hota hai, HTML execute nahi hota.
- Firebase rules user ko sirf apni chat aur admin ko authorized chat access deti hain.

## 5. Deploy ke baad test checklist

Har item ko actual browser aur real test account se check karein:

1. `/` home page open; refresh; direct `/AdminPanel.html` aur `/admin` route.
2. New test user signup/login; account profile Firebase `users/{uid}` mein.
3. Admin login; non-admin account ko Admin Panel access na mile.
4. User se chat message bhejein; Admin Panel → Support mein same message aana chahiye.
5. Admin se reply bhejein; user panel chat turant update ho.
6. User logout/login karke chat history preserve verify karein.
7. Redeem code generate karein; 1-day test code redeem karein; same code dobara reject ho.
8. Payment test ke liye real payment na karein jab tak aapka payment flow confirm na ho. Test record ko manually controlled test data se verify karein.
9. PRO grant/revoke/block/unblock/reset usage admin se test karein.
10. OCR API key ko DevTools Sources/Network response mein search karein; key nahi honi chahiye. Fast OCR request valid key ke saath test karein.
11. Free/Premium limits aur maintenance mode test karein.
12. PWA install, offline shell, Android refresh/direct route test karein.

## 6. Important route list

- `POST /api/account`
- `POST /api/admin`
- `POST /api/redeem`
- `POST /api/usage`
- `POST /api/payment-submit`
- `POST /api/fast-ocr` (PDF response)
- `GET /api/health`

All authenticated POST routes except health require `Authorization: Bearer FIREBASE_ID_TOKEN`.

## 7. Free plan aur limits

- Pages static hosting + Pages Functions ka use kiya gaya hai; is package mein paid Cloudflare feature configure nahi hai.
- Cloudflare Free aur OCR provider ki apni quota/limits apply hongi. OCR.Space API key/quota free hone ki guarantee is package se nahi di ja sakti.
- Usage heavy hone par Cloudflare Free Workers request limits hit ho sakti hain; billing upgrade automatically enable nahi hota.

## 8. Known limitations / pending live validation

- Firebase service account Secret, IAM role, OCR API key aur Cloudflare deployment aapke account mein set hone tak APIs live verify nahi ho sakti.
- Firebase Rules deploy karne ke baad real existing users ke saath regression test zaroori hai.
- Legacy payment data ke alag nested formats hon to Admin payment approval test karein; existing records ko manually delete na karein.
- PDF/OCR provider behavior, file-size limits aur PWA installation real device par test honge.
- Is ZIP mein koi Firebase data reset, user deletion, payment deletion ya automatic Netlify shutdown nahi hota.

## Rollback

Agar issue aaye: purani Netlify site ko active rakhein; Cloudflare custom domain switch na karein; Firebase Console se backup rules restore karein; aur Cloudflare deployment ko delete karne ke bajay previous deployment par rollback karein.
