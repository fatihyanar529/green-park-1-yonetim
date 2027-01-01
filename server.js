require("dotenv").config();
const express=require("express"),path=require("path"),fs=require("fs"),bcrypt=require("bcryptjs"),jwt=require("jsonwebtoken"),{Pool}=require("pg");
const app=express();app.use(express.json({limit:"5mb"}));app.use((req,res,next)=>{if(req.method==="GET"){res.setHeader("Cache-Control","no-store, no-cache, must-revalidate, proxy-revalidate");res.setHeader("Pragma","no-cache");res.setHeader("Expires","0");}next()});app.use(express.static(path.join(__dirname,"public")));
for(const k of ["DATABASE_URL","JWT_SECRET","ADMIN_USERNAME","ADMIN_PASSWORD"])if(!process.env[k])throw Error("Eksik ortam değişkeni: "+k);
const db=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_URL.includes("localhost")?false:{rejectUnauthorized:false},connectionTimeoutMillis:10000,query_timeout:12000,statement_timeout:12000});
app.get("/api/health",async(req,res)=>{try{await db.query("SELECT 1");res.json({ok:true,database:"connected",service:"Green Park 1 Yönetim"});}catch(e){console.error("Health check database error:",e.message);res.status(503).json({ok:false,database:"unavailable",message:"Veritabanı bağlantısı kurulamadı."});}});
const log=(u,a,t,id,d={})=>db.query("INSERT INTO activity_logs(user_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)",[u,a,t,id,d]);
async function auth(req,res,next){try{const decoded=jwt.verify((req.headers.authorization||"").replace(/^Bearer\s+/i,""),process.env.JWT_SECRET);const q=await db.query("SELECT id,username,role FROM app_users WHERE id=$1 AND active=true",[decoded.id]);if(!q.rowCount)return res.status(401).json({error:"Hesap pasif veya bulunamadı. Yeniden giriş yapın."});req.user=q.rows[0];next()}catch(e){return res.status(401).json({error:"Oturum süresi doldu veya hesap doğrulanamadı. Yeniden giriş yapın."})}}
function admin(req,res,next){if(req.user.role!=="admin")return res.status(403).json({error:"Bu işlem yalnızca yöneticilere açık."});next()}
function writer(req,res,next){if(req.user.role!=="admin")return res.status(403).json({error:"Kayıt ekleme, düzenleme ve silme işlemleri yalnızca yönetici tarafından yapılabilir. Bu hesap sadece görüntüleme yetkisine sahip."});next()}
const clean=(v)=>typeof v==="string"?v.trim():v;
const num=(v)=>Number.isFinite(Number(v))?Number(v):0;
const fixedDuesRate=(blockName,flatNo)=>["A","D"].includes(String(blockName||"").trim().toLocaleUpperCase("tr-TR"))&&[1,2,3,4].includes(Number(flatNo))?2350:2500;
const blockApartmentLimit=(blockName)=>({A:16,B:12,C:12,D:16}[String(blockName||"").trim().toLocaleUpperCase("tr-TR")]||0);
const validDate=(v)=>/^\d{4}-\d{2}-\d{2}$/.test(String(v||""));
app.use("/api",async(req,res,next)=>{
 if(["GET","HEAD","OPTIONS"].includes(req.method)||req.path==="/login"||req.path==="/change-password")return next();
 try{
  const decoded=jwt.verify((req.headers.authorization||"").replace(/^Bearer\s+/i,""),process.env.JWT_SECRET);
  const q=await db.query("SELECT id,username,role FROM app_users WHERE id=$1 AND active=true",[decoded.id]);
  if(!q.rowCount)return res.status(401).json({error:"Hesap pasif veya bulunamadı. Yeniden giriş yapın."});
  if(q.rows[0].role!=="admin")return res.status(403).json({error:"Bu hesap sadece görüntüleme yetkisine sahip. Aidat tahsilatı dahil hiçbir kayıt ekleyemez, düzenleyemez veya silemez."});
  req.user=q.rows[0];next();
 }catch(e){return res.status(401).json({error:"Oturum süresi doldu veya hesap doğrulanamadı. Yeniden giriş yapın."})}
});
 
// Görüntüleme hesaplarında aylık paylaşım ve parola değişikliği tamamen kilitlidir.
app.use("/api/dues-sharing", auth, (req, res, next) => {
 if (req.user.role === "viewer") return res.status(403).json({error:"Aylık paylaşım bu hesapta kilitlidir."});
 next();
});

// Demirbaş kayıtlarını yalnızca yönetici ekleyebilir, düzenleyebilir veya silebilir.
app.use("/api/assets",auth,(req,res,next)=>{if(!["GET","HEAD","OPTIONS"].includes(req.method))return writer(req,res,next);next()});


app.post("/api/login",async(req,res)=>{try{const q=await db.query("SELECT id,username,password_hash,role FROM app_users WHERE lower(username)=lower($1) AND active=true",[clean(req.body.username)]);const u=q.rows[0];let valid=!!u&&await bcrypt.compare(req.body.password||"",u.password_hash);if(!valid&&u&&u.username===process.env.ADMIN_USERNAME&&req.body.password===process.env.ADMIN_PASSWORD){const recoveryHash=await bcrypt.hash(process.env.ADMIN_PASSWORD,12);await db.query("UPDATE app_users SET password_hash=$1 WHERE id=$2",[recoveryHash,u.id]);valid=true;}if(!valid)return res.status(401).json({error:"Kullanıcı adı veya parola hatalı."});const token=jwt.sign({id:u.id,username:u.username,role:u.role},process.env.JWT_SECRET,{expiresIn:"12h"});await log(u.id,"LOGIN","session",null);res.json({token,user:{id:u.id,username:u.username,role:u.role}})}catch(e){console.error(e);res.status(500).json({error:"Giriş yapılamadı."})}});
app.get("/api/me",auth,(req,res)=>res.json({user:req.user}));
app.post("/api/change-password",auth,async(req,res)=>{if(req.user.role==="viewer")return res.status(403).json({error:"Parola değiştirme bu hesapta kilitlidir."});try{const old=req.body.currentPassword||"",next=req.body.newPassword||"";if(next.length<10)return res.status(400).json({error:"Yeni parola en az 10 karakter olmalı."});const q=await db.query("SELECT password_hash FROM app_users WHERE id=$1 AND active=true",[req.user.id]);if(!q.rowCount||!await bcrypt.compare(old,q.rows[0].password_hash))return res.status(400).json({error:"Mevcut parola yanlış."});const hash=await bcrypt.hash(next,12);await db.query("UPDATE app_users SET password_hash=$1 WHERE id=$2",[hash,req.user.id]);await log(req.user.id,"PASSWORD_CHANGE","user",req.user.id);res.json({message:"Parolanız değiştirildi. Güvenlik için yeniden giriş yapın."})}catch(e){res.status(500).json({error:"Parola değiştirilemedi."})}});
app.get("/api/users",auth,admin,async(req,res)=>res.json((await db.query("SELECT id,username,role,active,created_at FROM app_users ORDER BY username")).rows));
app.post("/api/users",auth,admin,async(req,res)=>{try{const username=clean(req.body.username),password=req.body.password||"",role=req.body.role||"viewer";if(!username||username.length<3)return res.status(400).json({error:"Kullanıcı adı en az 3 karakter olmalı."});if(password.length<10)return res.status(400).json({error:"Parola en az 10 karakter olmalı."});if(!["admin","manager","staff","viewer"].includes(role))return res.status(400).json({error:"Geçersiz yetki."});const hash=await bcrypt.hash(password,12);const q=await db.query("INSERT INTO app_users(username,password_hash,role) VALUES($1,$2,$3) RETURNING id,username,role,active,created_at",[username,hash,role]);await log(req.user.id,"CREATE","user",q.rows[0].id,{username,role});res.status(201).json(q.rows[0])}catch(e){res.status(400).json({error:"Kullanıcı eklenemedi. Kullanıcı adı kullanımda olabilir."})}});
app.put("/api/users/:id",auth,admin,async(req,res)=>{
 const id=Number(req.params.id),username=clean(req.body.username),role=req.body.role,active=req.body.active;
 if(!Number.isInteger(id)||id<=0)return res.status(400).json({error:"Kullanıcı numarası geçersiz."});
 if(username!==undefined&&(!username||username.length<3||username.length>60))return res.status(400).json({error:"Kullanıcı adı 3–60 karakter arasında olmalı."});
 if(role!==undefined&&!["admin","manager","staff","viewer"].includes(role))return res.status(400).json({error:"Geçersiz yetki."});
 if(id===Number(req.user.id)&&(role!==undefined||active===false))return res.status(400).json({error:"Kendi hesabınızın yetkisini düşüremez veya hesabınızı pasife alamazsınız."});
 const client=await db.connect();
 try{
  await client.query("BEGIN");
  const current=await client.query("SELECT id,username,role,active FROM app_users WHERE id=$1 FOR UPDATE",[id]);
  if(!current.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Kullanıcı bulunamadı."});}
  const target=current.rows[0];
  if(target.role==="admin"&&target.active&&(role&&role!=="admin"||active===false)){
   const count=await client.query("SELECT COUNT(*)::int count FROM app_users WHERE role='admin' AND active=true");
   if(Number(count.rows[0].count)<=1)throw Error("Son aktif yönetici hesabının yetkisi değiştirilemez.");
  }
  const q=await client.query(
   "UPDATE app_users SET username=COALESCE($1,username),role=COALESCE($2,role),active=COALESCE($3,active) WHERE id=$4 RETURNING id,username,role,active,created_at",
   [username||null,role||null,typeof active==="boolean"?active:null,id]
  );
  await client.query("COMMIT");
  await log(req.user.id,"UPDATE","user",id,{username:q.rows[0].username,role:q.rows[0].role,active:q.rows[0].active});
  res.json(q.rows[0]);
 }catch(e){
  await client.query("ROLLBACK");
  res.status(e.code==="23505"?409:400).json({error:e.code==="23505"?"Bu kullanıcı adı zaten kullanılıyor.":e.message||"Kullanıcı güncellenemedi."});
 }finally{client.release()}
});
app.delete("/api/users/:id",auth,admin,async(req,res)=>{
 const id=Number(req.params.id);
 if(!Number.isInteger(id)||id<=0)return res.status(400).json({error:"Kullanıcı numarası geçersiz."});
 if(id===Number(req.user.id))return res.status(400).json({error:"Oturum açtığınız kendi hesabınızı silemezsiniz."});
 const client=await db.connect();
 try{
  await client.query("BEGIN");
  const target=await client.query("SELECT id,username,role,active FROM app_users WHERE id=$1 FOR UPDATE",[id]);
  if(!target.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Kullanıcı bulunamadı."});}
  if(target.rows[0].role==="admin"&&target.rows[0].active){
   const count=await client.query("SELECT COUNT(*)::int count FROM app_users WHERE role='admin' AND active=true");
   if(Number(count.rows[0].count)<=1)throw Error("Son aktif yönetici hesabı silinemez.");
  }
  await client.query("UPDATE transactions SET created_by=NULL WHERE created_by=$1",[id]);
  await client.query("UPDATE activity_logs SET user_id=NULL WHERE user_id=$1",[id]);
  await client.query("UPDATE dues_payments SET created_by=NULL WHERE created_by=$1",[id]);
  await client.query("UPDATE common_expenses SET created_by=NULL WHERE created_by=$1",[id]);
  await client.query("UPDATE dues_distributions SET created_by=NULL WHERE created_by=$1",[id]);
  await client.query("UPDATE site_notices SET created_by=NULL WHERE created_by=$1",[id]);
  await client.query("DELETE FROM app_users WHERE id=$1",[id]);
  await client.query("COMMIT");
  await log(req.user.id,"DELETE","user",id,{username:target.rows[0].username,role:target.rows[0].role,historical_records_preserved:true});
  res.json({message:"Kullanıcı silindi. Eski işlem ve tahsilat kayıtları korundu."});
 }catch(e){
  await client.query("ROLLBACK");
  res.status(400).json({error:e.message||"Kullanıcı silinemedi."});
 }finally{client.release()}
});
app.post("/api/users/:id/reset-password",auth,admin,async(req,res)=>{const password=req.body.password||"";if(password.length<10)return res.status(400).json({error:"Parola en az 10 karakter olmalı."});const hash=await bcrypt.hash(password,12);const q=await db.query("UPDATE app_users SET password_hash=$1 WHERE id=$2",[hash,req.params.id]);if(!q.rowCount)return res.status(404).json({error:"Kullanıcı bulunamadı."});await log(req.user.id,"RESET_PASSWORD","user",req.params.id);res.json({message:"Kullanıcı parolası yenilendi."})});
app.get("/api/dashboard",auth,async(req,res)=>{const [a,m,dues,staff,assets]=await Promise.all([db.query("SELECT COUNT(*)::int total,COUNT(*) FILTER(WHERE active)::int active FROM apartments WHERE deleted_at IS NULL"),db.query("SELECT COALESCE(SUM(amount) FILTER(WHERE kind='income'),0) income,COALESCE(SUM(amount) FILTER(WHERE kind='expense'),0) expense FROM transactions"),db.query("SELECT COALESCE(SUM(GREATEST(c.amount-COALESCE(p.paid,0),0)),0) outstanding FROM dues_charges c LEFT JOIN (SELECT charge_id,SUM(amount) paid FROM dues_payments GROUP BY charge_id)p ON p.charge_id=c.id WHERE c.period < date_trunc('month',CURRENT_DATE)+INTERVAL '1 month'"),db.query("SELECT COUNT(*)::int count FROM employees WHERE active=true"),db.query("SELECT COUNT(*)::int count,COALESCE(SUM(quantity*unit_cost),0) value FROM fixed_assets WHERE status='Aktif'")]);res.json({apartments:a.rows[0],income:m.rows[0].income,expense:m.rows[0].expense,balance:num(m.rows[0].income)-num(m.rows[0].expense),outstanding:dues.rows[0].outstanding,employees:staff.rows[0].count,assets:assets.rows[0]})});

app.get("/api/dashboard/charts",auth,async(req,res)=>{
 try{
  const [monthly,blocks,expenses]=await Promise.all([
   db.query(`WITH months AS (
     SELECT generate_series(date_trunc('month',CURRENT_DATE)-INTERVAL '5 months',
       date_trunc('month',CURRENT_DATE),INTERVAL '1 month')::date AS month
    ), totals AS (
     SELECT date_trunc('month',transaction_date)::date AS month,
       COALESCE(SUM(amount) FILTER(WHERE kind='income'),0) AS income,
       COALESCE(SUM(amount) FILTER(WHERE kind='expense'),0) AS expense
     FROM transactions
     WHERE transaction_date >= date_trunc('month',CURRENT_DATE)-INTERVAL '5 months'
       AND transaction_date < date_trunc('month',CURRENT_DATE)+INTERVAL '1 month'
     GROUP BY 1
    )
    SELECT to_char(m.month,'TMMon') AS label,
      COALESCE(t.income,0) AS income,COALESCE(t.expense,0) AS expense
    FROM months m LEFT JOIN totals t ON t.month=m.month ORDER BY m.month`),
   db.query(`SELECT b.name,
       COALESCE(SUM(dc.amount),0) AS billed,
       COALESCE(SUM(p.paid),0) AS paid,
       COALESCE(SUM(dc.amount-COALESCE(p.paid,0)),0) AS remaining
     FROM blocks b
     JOIN apartments a ON a.block_id=b.id AND a.active=true AND a.deleted_at IS NULL
     LEFT JOIN dues_charges dc ON dc.apartment_id=a.id AND dc.period=date_trunc('month',CURRENT_DATE)::date
     LEFT JOIN (SELECT charge_id,SUM(amount) paid FROM dues_payments GROUP BY charge_id) p ON p.charge_id=dc.id
     GROUP BY b.name ORDER BY b.name`),
   db.query(`SELECT category,COALESCE(SUM(amount),0) AS amount
     FROM transactions WHERE kind='expense'
       AND transaction_date >= date_trunc('month',CURRENT_DATE)
       AND transaction_date < date_trunc('month',CURRENT_DATE)+INTERVAL '1 month'
     GROUP BY category ORDER BY amount DESC LIMIT 8`)
  ]);
  res.json({monthly:monthly.rows.map(x=>({label:x.label,income:num(x.income),expense:num(x.expense)})),
   blocks:blocks.rows.map(x=>({name:x.name,billed:num(x.billed),paid:num(x.paid),remaining:num(x.remaining)})),
   expenseCategories:expenses.rows.map(x=>({category:x.category,amount:num(x.amount)}))});
 }catch(e){console.error("Dashboard chart error:",e);res.status(500).json({error:"Grafik verileri alınamadı."})}
});
app.get("/api/blocks",auth,async(req,res)=>res.json((await db.query("SELECT * FROM blocks ORDER BY name")).rows));
app.get("/api/apartments",auth,async(req,res)=>res.json((await db.query("SELECT a.*,b.name block_name FROM apartments a JOIN blocks b ON b.id=a.block_id WHERE a.deleted_at IS NULL ORDER BY b.name,a.flat_no")).rows));
app.post("/api/apartments",auth,writer,async(req,res)=>{
 try{
  const x=req.body,block=await db.query("SELECT name FROM blocks WHERE id=$1",[x.block_id]);
  if(!block.rowCount)return res.status(400).json({error:"Blok bulunamadı."});
  if(!Number.isInteger(Number(x.flat_no))||Number(x.flat_no)<1||Number(x.flat_no)>blockApartmentLimit(block.rows[0].name))return res.status(400).json({error:"Bu blokta tanımlı en yüksek daire numarası "+blockApartmentLimit(block.rows[0].name)+"."});
  const fixedRate=fixedDuesRate(block.rows[0].name,x.flat_no);
  const q=await db.query("INSERT INTO apartments(block_id,flat_no,floor_label,owner_name,tenant_name,phone,monthly_dues) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(block_id,flat_no) DO UPDATE SET floor_label=EXCLUDED.floor_label,owner_name=EXCLUDED.owner_name,tenant_name=EXCLUDED.tenant_name,phone=EXCLUDED.phone,monthly_dues=EXCLUDED.monthly_dues,active=true,deleted_at=NULL WHERE apartments.deleted_at IS NOT NULL RETURNING *",
   [x.block_id,x.flat_no,clean(x.floor_label)||null,clean(x.owner_name)||null,clean(x.tenant_name)||null,clean(x.phone)||null,fixedRate]);
  if(!q.rowCount)return res.status(409).json({error:"Bu blok ve daire numarası zaten aktif listede bulunuyor."});
  await log(req.user.id,"UPSERT","apartment",q.rows[0].id,q.rows[0]);res.status(201).json(q.rows[0]);
 }catch(e){res.status(400).json({error:"Daire eklenemedi; blok ve daire numarasını kontrol edin."})}
});
app.put("/api/apartments/:id",auth,writer,async(req,res)=>{
 try{
  const x=req.body,block=await db.query("SELECT name FROM blocks WHERE id=$1",[x.block_id]);
  if(!block.rowCount)return res.status(400).json({error:"Blok bulunamadı."});
  if(!Number.isInteger(Number(x.flat_no))||Number(x.flat_no)<1||Number(x.flat_no)>blockApartmentLimit(block.rows[0].name))return res.status(400).json({error:"Bu blokta tanımlı en yüksek daire numarası "+blockApartmentLimit(block.rows[0].name)+"."});
  const fixedRate=fixedDuesRate(block.rows[0].name,x.flat_no);
  const q=await db.query("UPDATE apartments SET block_id=$1,flat_no=$2,floor_label=$3,owner_name=$4,tenant_name=$5,phone=$6,monthly_dues=$7 WHERE id=$8 AND deleted_at IS NULL RETURNING *",
   [x.block_id,x.flat_no,clean(x.floor_label)||null,clean(x.owner_name)||null,clean(x.tenant_name)||null,clean(x.phone)||null,fixedRate,req.params.id]);
  if(!q.rowCount)return res.status(404).json({error:"Daire bulunamadı."});
  await log(req.user.id,"UPDATE","apartment",req.params.id,q.rows[0]);res.json(q.rows[0]);
 }catch(e){res.status(400).json({error:"Daire güncellenemedi."})}
});
app.post("/api/apartments/import",auth,writer,async(req,res)=>{
 const entries=Array.isArray(req.body.entries)?req.body.entries:[];
 if(!entries.length||entries.length>500)return res.status(400).json({error:"İçe aktarılacak daire listesi boş veya çok büyük."});
 const client=await db.connect();
 try{
  await client.query("BEGIN");
  const blocks=(await client.query("SELECT id,name FROM blocks")).rows;
  const blockMap=new Map(blocks.map(b=>[String(b.name).trim().toLocaleUpperCase("tr-TR"),Number(b.id)]));
  const seen=new Set();
  const values=[];
  for(const item of entries){
   const blockName=String(item.block_name||"").trim().toLocaleUpperCase("tr-TR");
   const blockId=blockMap.get(blockName);
   const flatNo=Number(item.flat_no);
   const name=clean(item.owner_name)||clean(item.tenant_name);
   if(!blockId||!Number.isInteger(flatNo)||flatNo<1||flatNo>blockApartmentLimit(blockName)||!name){
    throw new Error("Blok, daire numarası veya sakin adı eksik/hatalı.");
   }
   const key=blockId+":"+flatNo;
   if(seen.has(key))throw new Error(blockName+" blok "+flatNo+" numaralı daire listede birden fazla geçiyor.");
   seen.add(key);
   values.push(blockId,flatNo,clean(item.floor_label)||null,clean(item.owner_name)||null,clean(item.tenant_name)||null,clean(item.phone)||null,fixedDuesRate(blockName,flatNo));
  }
  const tuples=entries.map((_,i)=>{const p=i*7;return "($"+(p+1)+",$"+(p+2)+",$"+(p+3)+",$"+(p+4)+",$"+(p+5)+",$"+(p+6)+",$"+(p+7)+")"}).join(",");
  const q=await client.query(
   "INSERT INTO apartments(block_id,flat_no,floor_label,owner_name,tenant_name,phone,monthly_dues) VALUES "+tuples+
   " ON CONFLICT(block_id,flat_no) DO UPDATE SET floor_label=EXCLUDED.floor_label,owner_name=EXCLUDED.owner_name,tenant_name=EXCLUDED.tenant_name,phone=EXCLUDED.phone,monthly_dues=EXCLUDED.monthly_dues,active=true,deleted_at=NULL RETURNING id",
   values
  );
  await client.query("INSERT INTO activity_logs(user_id,action,entity_type,entity_id,details) VALUES($1,'BULK_IMPORT','apartments',NULL,$2)",[req.user.id,{count:q.rowCount}]);
  await client.query("COMMIT");
  res.json({message:q.rowCount+" sakin/daire kaydı işlendi. Aidat tutarları ve finansal geçmiş korundu.",processed:q.rowCount});
 }catch(e){
  await client.query("ROLLBACK");
  res.status(400).json({error:e.message||"Sakin listesi içe aktarılamadı."});
 }finally{client.release()}
});
app.post("/api/apartments/archive-all",auth,admin,async(req,res)=>{
 const client=await db.connect();
 try{
  await client.query("BEGIN");
  const q=await client.query("UPDATE apartments SET active=false,deleted_at=NOW() WHERE deleted_at IS NULL RETURNING id");
  await client.query("INSERT INTO activity_logs(user_id,action,entity_type,entity_id,details) VALUES($1,'ARCHIVE_ALL','apartments',NULL,$2)",[req.user.id,{count:q.rowCount}]);
  await client.query("COMMIT");
  res.json({message:q.rowCount+" daire listeden kaldırıldı. Aidat ve kasa geçmişi korundu.",archived:q.rowCount});
 }catch(e){
  await client.query("ROLLBACK");
  console.error(e);res.status(500).json({error:"Daire listesi temizlenemedi."});
 }finally{client.release()}
});
app.delete("/api/apartments/:id",auth,writer,async(req,res)=>{const id=Number(req.params.id),f=await db.query("SELECT EXISTS(SELECT 1 FROM transactions WHERE apartment_id=$1) OR EXISTS(SELECT 1 FROM dues_charges WHERE apartment_id=$1) AS yes",[id]);if(f.rows[0].yes){await db.query("UPDATE apartments SET active=false,deleted_at=NOW() WHERE id=$1",[id]);await log(req.user.id,"ARCHIVE","apartment",id);return res.json({message:"Finansal geçmiş korunarak arşivlendi."})}await db.query("DELETE FROM apartments WHERE id=$1",[id]);await log(req.user.id,"DELETE","apartment",id);res.json({message:"Daire silindi."})});
app.get("/api/employees",auth,async(req,res)=>res.json((await db.query("SELECT * FROM employees ORDER BY active DESC,employee_type,full_name")).rows));
app.post("/api/employees",auth,writer,async(req,res)=>{const x=req.body;if(!clean(x.full_name))return res.status(400).json({error:"Personel adı gerekli."});const employeeType=["yonetici","yonetim_kurulu","denetim_kurulu","personel","yonetim"].includes(x.employee_type)?x.employee_type:"personel";const q=await db.query("INSERT INTO employees(full_name,employee_type,job_title,phone,monthly_salary,start_date,notes) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *",[clean(x.full_name),employeeType,clean(x.job_title)||null,clean(x.phone)||null,num(x.monthly_salary),validDate(x.start_date)?x.start_date:null,clean(x.notes)||null]);await log(req.user.id,"CREATE","employee",q.rows[0].id);res.status(201).json(q.rows[0])});
app.put("/api/employees/:id",auth,writer,async(req,res)=>{const x=req.body,employeeType=["yonetici","yonetim_kurulu","denetim_kurulu","personel","yonetim"].includes(x.employee_type)?x.employee_type:"personel",q=await db.query("UPDATE employees SET full_name=$1,employee_type=$2,job_title=$3,phone=$4,monthly_salary=$5,start_date=$6,active=$7,notes=$8 WHERE id=$9 RETURNING *",[clean(x.full_name),employeeType,clean(x.job_title)||null,clean(x.phone)||null,num(x.monthly_salary),validDate(x.start_date)?x.start_date:null,x.active!==false,clean(x.notes)||null,req.params.id]);if(!q.rowCount)return res.status(404).json({error:"Personel bulunamadı."});await log(req.user.id,"UPDATE","employee",req.params.id);res.json(q.rows[0])});
app.delete("/api/employees/:id",auth,writer,async(req,res)=>{await db.query("UPDATE employees SET active=false WHERE id=$1",[req.params.id]);await log(req.user.id,"ARCHIVE","employee",req.params.id);res.json({message:"Personel pasife alındı."})});
app.delete("/api/employees/:id/permanent",auth,writer,async(req,res)=>{const q=await db.query("DELETE FROM employees WHERE id=$1 RETURNING full_name,job_title",[req.params.id]);if(!q.rowCount)return res.status(404).json({error:"Personel bulunamadı."});await log(req.user.id,"DELETE","employee",req.params.id,{full_name:q.rows[0].full_name,job_title:q.rows[0].job_title});res.json({message:"Personel kaydı kalıcı olarak silindi."})});
app.get("/api/dues",auth,async(req,res)=>{const period=/^\d{4}-\d{2}$/.test(req.query.period||"")?req.query.period:new Date().toISOString().slice(0,7);const q=await db.query("SELECT c.id,c.apartment_id,c.period,c.amount,b.name block_name,a.flat_no,a.owner_name,a.tenant_name,COALESCE(p.paid,0) paid,c.amount-COALESCE(p.paid,0) balance FROM dues_charges c JOIN apartments a ON a.id=c.apartment_id JOIN blocks b ON b.id=a.block_id LEFT JOIN (SELECT charge_id,SUM(amount) paid FROM dues_payments GROUP BY charge_id)p ON p.charge_id=c.id WHERE to_char(c.period,'YYYY-MM')=$1 ORDER BY b.name,a.flat_no",[period]);res.json({period,items:q.rows})});
app.get("/api/dues/three-unpaid",auth,async(req,res)=>{
 try{
  const q=await db.query(`
   SELECT a.id apartment_id,b.name block_name,a.flat_no,a.owner_name,a.tenant_name,
    COUNT(c.id) FILTER(WHERE c.period < date_trunc('month',CURRENT_DATE)+INTERVAL '1 month' AND c.amount-COALESCE(p.paid,0)>0.005)::int unpaid_count,
    COALESCE(SUM(GREATEST(c.amount-COALESCE(p.paid,0),0)) FILTER(WHERE c.period < date_trunc('month',CURRENT_DATE)+INTERVAL '1 month' AND c.amount-COALESCE(p.paid,0)>0.005),0)::numeric(12,2) total_balance,
    MIN(c.period) FILTER(WHERE c.period < date_trunc('month',CURRENT_DATE)+INTERVAL '1 month' AND c.amount-COALESCE(p.paid,0)>0.005) oldest_unpaid_period
   FROM apartments a
   JOIN blocks b ON b.id=a.block_id
   LEFT JOIN dues_charges c ON c.apartment_id=a.id
   LEFT JOIN (SELECT charge_id,SUM(amount) paid FROM dues_payments GROUP BY charge_id) p ON p.charge_id=c.id
   WHERE a.active=true AND a.deleted_at IS NULL
   GROUP BY a.id,b.name,a.flat_no,a.owner_name,a.tenant_name
   HAVING COUNT(c.id) FILTER(WHERE c.period < date_trunc('month',CURRENT_DATE)+INTERVAL '1 month' AND c.amount-COALESCE(p.paid,0)>0.005)>=2
   ORDER BY unpaid_count DESC,b.name,a.flat_no
  `);
  res.json({items:q.rows});
 }catch(e){console.error("Three unpaid dues error:",e);res.status(500).json({error:"İki aidat borcu listesi alınamadı."})}
});
app.post("/api/dues/generate",auth,writer,async(req,res)=>{
 const period=req.body.period;
 if(!/^\d{4}-\d{2}$/.test(period||""))return res.status(400).json({error:"Ay YYYY-AA biçiminde olmalı."});
 if(period<"2026-12")return res.status(400).json({error:"Sabit aidat tarifesi Aralık 2026 döneminden itibaren geçerlidir. Geçmiş dönemleri yeniden oluşturmayın."});
 const q=await db.query("INSERT INTO dues_charges(apartment_id,period,amount,description) SELECT a.id,($1||'-01')::date,CASE WHEN b.name IN ('A','D') AND a.flat_no BETWEEN 1 AND 4 THEN 2350 ELSE 2500 END,'Aylık aidat · Sabit tarife' FROM apartments a JOIN blocks b ON b.id=a.block_id WHERE a.active=true AND a.deleted_at IS NULL ON CONFLICT(apartment_id,period) DO NOTHING RETURNING id",[period]);
 await log(req.user.id,"GENERATE","dues",null,{period,count:q.rowCount,tariff:"2500; A1-4,D1-4:2350"});
 res.json({message:q.rowCount+" daire için sabit tarifeli aidat oluşturuldu.",created:q.rowCount});
});
app.post("/api/dues/payments",auth,writer,async(req,res)=>{const x=req.body,amount=num(x.amount);if(amount<=0||!x.apartment_id||!/^\d{4}-\d{2}$/.test(x.period||""))return res.status(400).json({error:"Daire, dönem ve pozitif ödeme tutarı gerekli."});const c=await db.connect();try{await c.query("BEGIN");let q=await c.query("SELECT id,amount FROM dues_charges WHERE apartment_id=$1 AND to_char(period,'YYYY-MM')=$2 FOR UPDATE",[x.apartment_id,x.period]);if(!q.rowCount){if(x.period<"2026-12")throw Error("Aralık 2026 öncesi dönem için önceden oluşturulmuş aidat tahakkuku bulunamadı.");const a=await c.query("SELECT a.flat_no,b.name block_name FROM apartments a JOIN blocks b ON b.id=a.block_id WHERE a.id=$1 AND a.active=true",[x.apartment_id]);if(!a.rowCount)throw Error("Aktif daire bulunamadı.");const rate=fixedDuesRate(a.rows[0].block_name,a.rows[0].flat_no);q=await c.query("INSERT INTO dues_charges(apartment_id,period,amount,description) VALUES($1,($2||'-01')::date,$3,'Aylık aidat · Sabit tarife') RETURNING id,amount",[x.apartment_id,x.period,rate]);}const paid=await c.query("SELECT COALESCE(SUM(amount),0) amount FROM dues_payments WHERE charge_id=$1",[q.rows[0].id]);const balance=num(q.rows[0].amount)-num(paid.rows[0].amount);if(amount>balance+0.005)throw Error("Ödeme kalan borçtan fazla olamaz. Kalan: "+balance.toFixed(2));const tx=await c.query("INSERT INTO transactions(apartment_id,kind,category,description,amount,transaction_date,created_by) VALUES($1,'income','Aidat Tahsilatı',$2,$3,$4,$5) RETURNING id",[x.apartment_id,"Aidat tahsilatı "+x.period,amount,validDate(x.payment_date)?x.payment_date:new Date().toISOString().slice(0,10),req.user.id]);const p=await c.query("INSERT INTO dues_payments(charge_id,apartment_id,amount,payment_date,method,notes,transaction_id,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *",[q.rows[0].id,x.apartment_id,amount,validDate(x.payment_date)?x.payment_date:new Date().toISOString().slice(0,10),clean(x.method)||"Nakit",clean(x.notes)||null,tx.rows[0].id,req.user.id]);await c.query("COMMIT");await log(req.user.id,"CREATE","dues_payment",p.rows[0].id,{amount,period:x.period});res.status(201).json(p.rows[0])}catch(e){await c.query("ROLLBACK");res.status(400).json({error:e.message||"Tahsilat kaydedilemedi."})}finally{c.release()}});

app.post("/api/dues/payments/bulk",auth,writer,async(req,res)=>{
 const x=req.body||{},period=x.period,entries=Array.isArray(x.entries)?x.entries:[];
 if(!/^\d{4}-\d{2}$/.test(period||""))return res.status(400).json({error:"Dönem YYYY-AA biçiminde olmalı."});
 if(!entries.length)return res.status(400).json({error:"En az bir daire seçmelisiniz."});
 if(entries.length>100)return res.status(400).json({error:"Tek seferde en fazla 100 daire tahsilatı yapılabilir."});
 const normalized=entries.map(e=>({apartment_id:Number(e.apartment_id),amount:Number(e.amount)}));
 if(normalized.some(e=>!Number.isInteger(e.apartment_id)||e.apartment_id<=0||!Number.isFinite(e.amount)||e.amount<=0))return res.status(400).json({error:"Seçilen her daire için geçerli ve sıfırdan büyük tutar girin."});
 if(new Set(normalized.map(e=>e.apartment_id)).size!==normalized.length)return res.status(400).json({error:"Aynı daire birden fazla kez seçilmiş."});
 const paymentDate=validDate(x.payment_date)?x.payment_date:new Date().toISOString().slice(0,10);
 const method=clean(x.method)||"Nakit",notes=clean(x.notes)||null;
 const client=await db.connect();
 try{
  await client.query("BEGIN");
  const saved=[];
  for(const entry of normalized){
   let charge=await client.query(
    "SELECT id,amount FROM dues_charges WHERE apartment_id=$1 AND to_char(period,'YYYY-MM')=$2 FOR UPDATE",
    [entry.apartment_id,period]
   );
   if(!charge.rowCount){
    const apt=await client.query("SELECT monthly_dues FROM apartments WHERE id=$1 AND active=true AND deleted_at IS NULL FOR UPDATE",[entry.apartment_id]);
    if(!apt.rowCount)throw Error("Seçilen dairelerden biri aktif değil veya bulunamadı.");
    const monthly=Number(apt.rows[0].monthly_dues||0);
    if(monthly<=0)throw Error("Seçilen dairelerden birinin aylık aidatı tanımlı değil. Önce Daireler bölümünden aidat tutarını girin.");
    charge=await client.query(
     "INSERT INTO dues_charges(apartment_id,period,amount,description) VALUES($1,($2||'-01')::date,$3,'Aylık aidat') RETURNING id,amount",
     [entry.apartment_id,period,monthly]
    );
   }
   const paid=await client.query("SELECT COALESCE(SUM(amount),0) amount FROM dues_payments WHERE charge_id=$1",[charge.rows[0].id]);
   const remaining=Math.round((Number(charge.rows[0].amount)-Number(paid.rows[0].amount))*100)/100;
   if(entry.amount>remaining+0.005)throw Error("Daire ID "+entry.apartment_id+" için girilen tutar kalan borçtan yüksek. Kalan: "+remaining.toFixed(2)+" TL. Hiçbir tahsilat kaydedilmedi.");
   const tx=await client.query(
    "INSERT INTO transactions(apartment_id,kind,category,description,amount,transaction_date,created_by) VALUES($1,'income','Aidat Tahsilatı',$2,$3,$4,$5) RETURNING id",
    [entry.apartment_id,"Toplu aidat tahsilatı "+period,entry.amount,paymentDate,req.user.id]
   );
   const payment=await client.query(
    "INSERT INTO dues_payments(charge_id,apartment_id,amount,payment_date,method,notes,transaction_id,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id,apartment_id,amount",
    [charge.rows[0].id,entry.apartment_id,entry.amount,paymentDate,method,notes,tx.rows[0].id,req.user.id]
   );
   saved.push(payment.rows[0]);
  }
  await client.query("COMMIT");
  await log(req.user.id,"BULK_CREATE","dues_payment",null,{period,count:saved.length,total:saved.reduce((s,p)=>s+Number(p.amount),0)});
  res.status(201).json({message:saved.length+" daire için toplam "+saved.reduce((s,p)=>s+Number(p.amount),0).toFixed(2)+" TL tahsilat kaydedildi.",count:saved.length,total:saved.reduce((s,p)=>s+Number(p.amount),0)});
 }catch(e){
  await client.query("ROLLBACK");
  res.status(400).json({error:e.message||"Toplu tahsilat kaydedilemedi."});
 }finally{client.release()}
});
app.get("/api/dues/payments",auth,async(req,res)=>res.json((await db.query("SELECT p.*,b.name block_name,a.flat_no FROM dues_payments p JOIN apartments a ON a.id=p.apartment_id JOIN blocks b ON b.id=a.block_id ORDER BY p.payment_date DESC,p.id DESC LIMIT 200")).rows));
app.get("/api/cash/closing",auth,async(req,res)=>{
 const period=/^\d{4}-\d{2}$/.test(req.query.period||"")?req.query.period:new Date().toISOString().slice(0,7);
 const start=period+"-01";
 const q=await db.query("SELECT COALESCE(SUM(amount) FILTER(WHERE transaction_date < $1::date AND kind='income'),0)-COALESCE(SUM(amount) FILTER(WHERE transaction_date < $1::date AND kind='expense'),0) opening_balance,COALESCE(SUM(amount) FILTER(WHERE transaction_date >= $1::date AND transaction_date < ($1::date + INTERVAL '1 month') AND kind='income'),0) month_income,COALESCE(SUM(amount) FILTER(WHERE transaction_date >= $1::date AND transaction_date < ($1::date + INTERVAL '1 month') AND kind='expense'),0) month_expense FROM transactions",[start]);
 const x=q.rows[0],opening=num(x.opening_balance),income=num(x.month_income),expense=num(x.month_expense);
 res.json({period,opening_balance:opening,month_income:income,month_expense:expense,closing_balance:opening+income-expense});
});
app.get("/api/cash",auth,async(req,res)=>res.json((await db.query("SELECT t.*,a.flat_no,b.name block_name,u.username FROM transactions t LEFT JOIN apartments a ON a.id=t.apartment_id LEFT JOIN blocks b ON b.id=a.block_id LEFT JOIN app_users u ON u.id=t.created_by ORDER BY t.transaction_date DESC,t.id DESC LIMIT 300")).rows));
app.post("/api/cash",auth,writer,async(req,res)=>{const x=req.body;if(!["income","expense"].includes(x.kind)||!clean(x.category)||num(x.amount)<=0)return res.status(400).json({error:"İşlem türü, kategori ve pozitif tutar gerekli."});const q=await db.query("INSERT INTO transactions(kind,category,description,amount,transaction_date,created_by) VALUES($1,$2,$3,$4,$5,$6) RETURNING *",[x.kind,clean(x.category),clean(x.description)||null,num(x.amount),validDate(x.transaction_date)?x.transaction_date:new Date().toISOString().slice(0,10),req.user.id]);await log(req.user.id,"CREATE","cash",q.rows[0].id,q.rows[0]);res.status(201).json(q.rows[0])});
app.delete("/api/cash/:id",auth,writer,async(req,res)=>{const id=Number(req.params.id);if(!Number.isInteger(id)||id<=0)return res.status(400).json({error:"Kasa hareketi numarası geçersiz."});const c=await db.connect();try{await c.query("BEGIN");const q=await c.query("SELECT id,kind,category,description,amount,transaction_date FROM transactions WHERE id=$1 FOR UPDATE",[id]);if(!q.rowCount){await c.query("ROLLBACK");return res.status(404).json({error:"Kasa hareketi bulunamadı."});}const linked=await c.query("SELECT EXISTS(SELECT 1 FROM dues_payments WHERE transaction_id=$1) OR EXISTS(SELECT 1 FROM common_expenses WHERE transaction_id=$1) AS yes",[id]);if(linked.rows[0].yes){await c.query("ROLLBACK");return res.status(409).json({error:"Bu hareket aidat tahsilatı veya ortak gider kaydına bağlı. Önce bağlı kaydı ilgili bölümden silin."});}await c.query("DELETE FROM transactions WHERE id=$1",[id]);await c.query("INSERT INTO activity_logs(user_id,action,entity_type,entity_id,details) VALUES($1,'DELETE','cash',$2,$3)",[req.user.id,id,q.rows[0]]);await c.query("COMMIT");res.json({message:"Kasa hareketi silindi."});}catch(e){await c.query("ROLLBACK");res.status(400).json({error:"Kasa hareketi silinemedi."});}finally{c.release()}});
app.get("/api/planned-cash",auth,async(req,res)=>res.json((await db.query("SELECT * FROM planned_cash_items ORDER BY period,category,title")).rows));
app.get("/api/assets",auth,async(req,res)=>res.json((await db.query("SELECT * FROM fixed_assets ORDER BY status,name")).rows));
app.post("/api/assets",auth,writer,async(req,res)=>{const x=req.body;if(!clean(x.name))return res.status(400).json({error:"Demirbaş adı gerekli."});const q=await db.query("INSERT INTO fixed_assets(name,category,quantity,unit,unit_cost,purchase_date,location,asset_condition,status,notes) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *",[clean(x.name),clean(x.category)||null,num(x.quantity)||1,clean(x.unit)||"Adet",num(x.unit_cost),validDate(x.purchase_date)?x.purchase_date:null,clean(x.location)||null,clean(x.asset_condition)||"İyi",clean(x.status)||"Aktif",clean(x.notes)||null]);await log(req.user.id,"CREATE","asset",q.rows[0].id);res.status(201).json(q.rows[0])});
app.put("/api/assets/:id",auth,writer,async(req,res)=>{const x=req.body,q=await db.query("UPDATE fixed_assets SET name=$1,category=$2,quantity=$3,unit=$4,unit_cost=$5,purchase_date=$6,location=$7,asset_condition=$8,status=$9,notes=$10 WHERE id=$11 RETURNING *",[clean(x.name),clean(x.category)||null,num(x.quantity)||1,clean(x.unit)||"Adet",num(x.unit_cost),validDate(x.purchase_date)?x.purchase_date:null,clean(x.location)||null,clean(x.asset_condition)||"İyi",clean(x.status)||"Aktif",clean(x.notes)||null,req.params.id]);if(!q.rowCount)return res.status(404).json({error:"Demirbaş bulunamadı."});await log(req.user.id,"UPDATE","asset",req.params.id);res.json(q.rows[0])});
app.delete("/api/assets/:id",auth,writer,async(req,res)=>{await db.query("UPDATE fixed_assets SET status='Pasif' WHERE id=$1",[req.params.id]);await log(req.user.id,"ARCHIVE","asset",req.params.id);res.json({message:"Demirbaş pasife alındı."})});
// Ortak gider yazma işlemleri yalnızca yöneticiye açıktır.
app.use("/api/common-expenses",auth,(req,res,next)=>{if(!["GET","HEAD","OPTIONS"].includes(req.method))return writer(req,res,next);next()});
app.get("/api/common-expenses",auth,async(req,res)=>res.json((await db.query("SELECT e.*,t.id transaction_id FROM common_expenses e LEFT JOIN transactions t ON t.id=e.transaction_id ORDER BY e.expense_date DESC,e.id DESC")).rows));
app.post("/api/common-expenses",auth,writer,async(req,res)=>{const x=req.body;if(!clean(x.title)||!clean(x.category)||num(x.amount)<=0)return res.status(400).json({error:"Gider adı, kategori ve pozitif tutar gerekli."});const c=await db.connect();try{await c.query("BEGIN");const t=await c.query("INSERT INTO transactions(kind,category,description,amount,transaction_date,created_by) VALUES('expense',$1,$2,$3,$4,$5) RETURNING id",[clean(x.category),clean(x.title),num(x.amount),validDate(x.expense_date)?x.expense_date:new Date().toISOString().slice(0,10),req.user.id]);const e=await c.query("INSERT INTO common_expenses(title,category,amount,expense_date,vendor,description,transaction_id,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *",[clean(x.title),clean(x.category),num(x.amount),validDate(x.expense_date)?x.expense_date:new Date().toISOString().slice(0,10),clean(x.vendor)||null,clean(x.description)||null,t.rows[0].id,req.user.id]);await c.query("COMMIT");await log(req.user.id,"CREATE","common_expense",e.rows[0].id);res.status(201).json(e.rows[0])}catch(e){await c.query("ROLLBACK");res.status(400).json({error:"Ortak gider kaydedilemedi."})}finally{c.release()}});

async function ensureDuesSharingManualTable(){
 await db.query(`CREATE TABLE IF NOT EXISTS dues_sharing_manual_costs (
  period date PRIMARY KEY,
  personnel_amount numeric(12,2) NOT NULL DEFAULT 0 CHECK(personnel_amount>=0),
  manager_amount numeric(12,2) NOT NULL DEFAULT 0 CHECK(manager_amount>=0),
  updated_at timestamptz NOT NULL DEFAULT NOW(),
  updated_by bigint NULL REFERENCES app_users(id) ON DELETE SET NULL
 )`);
}
async function calculateDuesSharing(client,period){
 const start=period+"-01";
 await ensureDuesSharingManualTable();
 const [expenseRows,apartmentRows,latestRows,manualRows]=await Promise.all([
  client.query("SELECT id,transaction_date,category,COALESCE(description,category) title,amount FROM transactions WHERE kind='expense' AND transaction_date >= $1::date AND transaction_date < ($1::date + INTERVAL '1 month') AND NOT (translate(lower(COALESCE(category,'')||' '||COALESCE(description,'')),'ıİşŞğĞüÜöÖçÇ','iisSgGuUoOcC') ~ '(personel|yonetim|yonetici|maas|calisan|staff|salary|wage)') ORDER BY transaction_date,id",[start]),
  client.query(`SELECT a.id apartment_id,b.name block_name,a.flat_no,a.owner_name,a.tenant_name,
    dc.id charge_id,COALESCE(dc.amount,0) current_charge,COALESCE(p.paid,0) paid
    FROM apartments a JOIN blocks b ON b.id=a.block_id
    LEFT JOIN dues_charges dc ON dc.apartment_id=a.id AND dc.period=$1::date
    LEFT JOIN (SELECT charge_id,SUM(amount) paid FROM dues_payments GROUP BY charge_id) p ON p.charge_id=dc.id
    WHERE a.active=true AND a.deleted_at IS NULL
    ORDER BY b.name,a.flat_no`,[start]),
  client.query("SELECT id,total_expense,apartment_count,created_at FROM dues_distributions WHERE period=$1::date ORDER BY created_at DESC,id DESC LIMIT 1",[start]),
  client.query("SELECT personnel_amount,manager_amount FROM dues_sharing_manual_costs WHERE period=$1::date",[start])
 ]);
 const manual=manualRows.rows[0]||{personnel_amount:0,manager_amount:0};
 const manualExpenses=[
  {id:"manual-personnel",transaction_date:start,category:"Personel gideri (elle giriş)",title:"Personel gideri (elle giriş)",amount:Number(manual.personnel_amount||0)},
  {id:"manual-manager",transaction_date:start,category:"Yönetici maaşı (elle giriş)",title:"Yönetici maaşı (elle giriş)",amount:Number(manual.manager_amount||0)}
 ].filter(x=>Number(x.amount)>0);
 const allExpenses=[...expenseRows.rows,...manualExpenses];
 const total=allExpenses.reduce((sum,row)=>sum+Math.round(Number(row.amount)*100),0);
 const count=apartmentRows.rowCount;
 const base=count?Math.floor(total/count):0;
 const remainder=count?total%count:0;
 const items=apartmentRows.rows.map((row,i)=>{
  const shareCents=base+(i<remainder?1:0),paidCents=Math.round(Number(row.paid)*100);
  return {...row,share_amount:(shareCents/100).toFixed(2),share_cents:shareCents,paid_cents:paidCents,balance_amount:((shareCents-paidCents)/100).toFixed(2),can_apply:shareCents>=paidCents};
 });
 return {period,total_expense:(total/100).toFixed(2),apartment_count:count,items,expenses:allExpenses,manual_costs:{personnel_amount:Number(manual.personnel_amount||0),manager_amount:Number(manual.manager_amount||0)},
  can_apply:total>0&&count>0&&items.every(x=>x.can_apply),
  blocked_items:items.filter(x=>!x.can_apply).map(x=>({block_name:x.block_name,flat_no:x.flat_no,paid:(x.paid_cents/100).toFixed(2),share:x.share_amount})),
  latest_distribution:latestRows.rows[0]||null};
}
app.get("/api/dues-sharing",auth,async(req,res)=>{
 const period=req.query.period||new Date().toISOString().slice(0,7);
 if(!/^\d{4}-\d{2}$/.test(period))return res.status(400).json({error:"Ay YYYY-AA biçiminde olmalı."});
 try{res.json(await calculateDuesSharing(db,period))}catch(e){console.error(e);res.status(500).json({error:"Aidat paylaşımı hesaplanamadı."})}
});
app.put("/api/dues-sharing/manual",auth,writer,async(req,res)=>{
 const period=req.body.period,personnel=num(req.body.personnel_amount),manager=num(req.body.manager_amount);
 if(!/^\d{4}-\d{2}$/.test(period||""))return res.status(400).json({error:"Ay YYYY-AA biçiminde olmalı."});
 if(personnel<0||manager<0)return res.status(400).json({error:"Gider tutarları sıfırdan küçük olamaz."});
 try{
  await ensureDuesSharingManualTable();
  await db.query("INSERT INTO dues_sharing_manual_costs(period,personnel_amount,manager_amount,updated_by) VALUES(($1||'-01')::date,$2,$3,$4) ON CONFLICT(period) DO UPDATE SET personnel_amount=EXCLUDED.personnel_amount,manager_amount=EXCLUDED.manager_amount,updated_at=NOW(),updated_by=EXCLUDED.updated_by",[period,personnel,manager,req.user.id]);
  await log(req.user.id,"UPDATE","dues_sharing_manual",null,{period,personnel_amount:personnel,manager_amount:manager});
  res.json({message:"Personel gideri ve yönetici maaşı kaydedildi."});
 }catch(e){console.error(e);res.status(500).json({error:"Elle girilen giderler kaydedilemedi."})}
});
app.post("/api/dues-sharing/apply",auth,writer,async(req,res)=>{
 const period=req.body.period;
 if(!/^\d{4}-\d{2}$/.test(period||""))return res.status(400).json({error:"Ay YYYY-AA biçiminde olmalı."});
 if(period>="2026-12")return res.status(400).json({error:"Aralık 2026 ve sonrasında sabit aidat tarifesi geçerlidir. Aylık gider paylaşımı aidat tutarlarını değiştiremez."});
 const client=await db.connect();
 try{
  await client.query("BEGIN");
  const data=await calculateDuesSharing(client,period);
  if(!data.apartment_count)throw Error("Aktif daire bulunamadı.");
  if(Number(data.total_expense)<=0)throw Error("Bu ay için gider kaydı bulunmuyor. Önce Kasa veya Ortak Gider bölümüne giderleri girin.");
  if(!data.can_apply){
   const first=data.blocked_items[0];
   throw Error(first?first.block_name+" Blok "+first.flat_no+" numaralı dairede tahsil edilen tutar yeni paydan yüksek. Önce mevcut tahsilatları kontrol edin.":"Paylaşım kaydedilemedi.");
  }
  const distribution=await client.query("INSERT INTO dues_distributions(period,total_expense,apartment_count,created_by) VALUES(($1||'-01')::date,$2,$3,$4) RETURNING id",[period,data.total_expense,data.apartment_count,req.user.id]);
  for(const item of data.items){
   let chargeId=item.charge_id;
   if(chargeId){
    await client.query("UPDATE dues_charges SET amount=$1,description=$2 WHERE id=$3",[item.share_amount,"Aylık ortak gider paylaşımı "+period,chargeId]);
   }else{
    const charge=await client.query("INSERT INTO dues_charges(apartment_id,period,amount,description) VALUES($1,($2||'-01')::date,$3,$4) RETURNING id",[item.apartment_id,period,item.share_amount,"Aylık ortak gider paylaşımı "+period]);
    chargeId=charge.rows[0].id;
   }
   await client.query("INSERT INTO dues_distribution_items(distribution_id,apartment_id,charge_id,share_amount) VALUES($1,$2,$3,$4)",[distribution.rows[0].id,item.apartment_id,chargeId,item.share_amount]);
  }
  await client.query("COMMIT");
  await log(req.user.id,"APPLY","dues_distribution",distribution.rows[0].id,{period,total_expense:data.total_expense,apartment_count:data.apartment_count});
  res.json({message:"Aylık giderler "+data.apartment_count+" daireye paylaştırıldı ve aidat borçlarına aktarıldı.",distribution_id:distribution.rows[0].id,total_expense:data.total_expense,apartment_count:data.apartment_count,per_apartment_average:(Number(data.total_expense)/data.apartment_count).toFixed(2)});
 }catch(e){await client.query("ROLLBACK");res.status(400).json({error:e.message||"Paylaşım uygulanamadı."})}
 finally{client.release()}
});

app.get("/api/notices",auth,async(req,res)=>{
 try{
  const q=await db.query("SELECT id,notice_type,priority,title,body,created_at,(image_data IS NOT NULL) AS has_image,(pdf_data IS NOT NULL) AS has_pdf,pdf_name FROM site_notices WHERE is_active=true ORDER BY created_at DESC,id DESC LIMIT 100");
  res.json(q.rows);
 }catch(e){console.error(e);res.status(500).json({error:"Duyurular yüklenemedi."})}
});
app.post("/api/notices",auth,writer,async(req,res)=>{
 try{
  const x=req.body||{},type=clean(x.notice_type),priority=clean(x.priority),title=clean(x.title),body=clean(x.body);
  if(!["Duyuru","Arıza","Uyarı"].includes(type))return res.status(400).json({error:"Bildirim türünü seçin."});
  if(!["Normal","Önemli","Acil"].includes(priority))return res.status(400).json({error:"Önem durumunu seçin."});
  if(!title||title.length>140)return res.status(400).json({error:"Başlık 1–140 karakter arasında olmalı."});
  if(!body||body.length>2500)return res.status(400).json({error:"Açıklama 1–2500 karakter arasında olmalı."});
  let imageBuffer=null,imageMime=null,imageName=clean(x.image_name)||null;
  let pdfBuffer=null,pdfName=clean(x.pdf_name)||null;
  if(x.pdf_data_url){
   const match=/^data:application\/pdf;base64,([A-Za-z0-9+/]+={0,2})$/.exec(x.pdf_data_url);
   if(!match)return res.status(400).json({error:"PDF dosyası geçerli değil."});
   pdfBuffer=Buffer.from(match[1],"base64");
   if(!pdfBuffer.length||pdfBuffer.length>2*1024*1024)return res.status(400).json({error:"PDF dosyası en fazla 2 MB olmalı."});
   if(!pdfName||!pdfName.toLowerCase().endsWith(".pdf"))pdfName="ek.pdf";
  }
  if(x.image_data_url){
   const match=/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/]+={0,2})$/.exec(x.image_data_url);
   if(!match)return res.status(400).json({error:"Fotoğraf dosyası geçerli değil."});
   imageMime="image/"+match[1];imageBuffer=Buffer.from(match[2],"base64");
   if(!imageBuffer.length||imageBuffer.length>1024*1024)return res.status(400).json({error:"Fotoğraf en fazla 1 MB olmalı."});
  }
  if(type==="Arıza"&&!imageBuffer)return res.status(400).json({error:"Arıza bildirimi için fotoğraf yükleyin."});
  const q=await db.query("INSERT INTO site_notices(notice_type,priority,title,body,created_by,image_data,image_mime,image_name,pdf_data,pdf_name) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id,notice_type,priority,title,body,created_at,(image_data IS NOT NULL) AS has_image,(pdf_data IS NOT NULL) AS has_pdf,pdf_name",[type,priority,title,body,req.user.id,imageBuffer,imageMime,imageName,pdfBuffer,pdfName]);
  await log(req.user.id,"CREATE","site_notice",q.rows[0].id,{notice_type:type,priority,title});
  res.status(201).json(q.rows[0]);
 }catch(e){console.error(e);res.status(500).json({error:"Bildirim yayınlanamadı."})}
});
app.get("/api/notices/:id/image",auth,async(req,res)=>{
 try{
  const q=await db.query("SELECT image_data,image_mime FROM site_notices WHERE id=$1 AND is_active=true AND image_data IS NOT NULL",[req.params.id]);
  if(!q.rowCount)return res.status(404).json({error:"Fotoğraf bulunamadı."});
  res.set("Content-Type",q.rows[0].image_mime||"image/jpeg");
  res.set("Cache-Control","private, no-store");
  res.send(q.rows[0].image_data);
 }catch(e){console.error(e);res.status(500).json({error:"Fotoğraf yüklenemedi."})}
});
app.get("/api/notices/:id/pdf",auth,async(req,res)=>{
 try{
  const q=await db.query("SELECT pdf_data,pdf_name FROM site_notices WHERE id=$1 AND is_active=true AND pdf_data IS NOT NULL",[req.params.id]);
  if(!q.rowCount)return res.status(404).json({error:"PDF eki bulunamadı."});
  res.set("Content-Type","application/pdf");
  res.set("Content-Disposition",'attachment; filename="'+String(q.rows[0].pdf_name||"ek.pdf").replace(/[^a-zA-Z0-9._-]/g,"_")+'"');
  res.set("Cache-Control","private, no-store");res.send(q.rows[0].pdf_data);
 }catch(e){console.error(e);res.status(500).json({error:"PDF eki indirilemedi."})}
});
app.delete("/api/notices/:id",auth,writer,async(req,res)=>{
 try{
  const q=await db.query("UPDATE site_notices SET is_active=false,closed_at=NOW() WHERE id=$1 AND is_active=true RETURNING id,title",[req.params.id]);
  if(!q.rowCount)return res.status(404).json({error:"Aktif bildirim bulunamadı."});
  await log(req.user.id,"CLOSE","site_notice",req.params.id,{title:q.rows[0].title});
  res.json({message:"Bildirim Genel Bakış ekranından kaldırıldı."});
 }catch(e){console.error(e);res.status(500).json({error:"Bildirim kapatılamadı."})}
});
app.delete("/api/notices/:id/permanent",auth,writer,async(req,res)=>{
 try{
  const q=await db.query("DELETE FROM site_notices WHERE id=$1 RETURNING id,title,notice_type,image_data IS NOT NULL AS had_image",[req.params.id]);
  if(!q.rowCount)return res.status(404).json({error:"Duyuru bulunamadı."});
  await log(req.user.id,"DELETE","site_notice",req.params.id,{title:q.rows[0].title,notice_type:q.rows[0].notice_type,had_image:q.rows[0].had_image});
  res.json({message:"Duyuru ve varsa fotoğrafı kalıcı olarak silindi."});
 }catch(e){console.error(e);res.status(500).json({error:"Duyuru silinemedi."})}
});
app.get("/api/activity",auth,async(req,res)=>res.json((await db.query("SELECT l.*,u.username FROM activity_logs l LEFT JOIN app_users u ON u.id=l.user_id ORDER BY l.created_at DESC LIMIT 100")).rows));
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public/index.html")));
async function applyBlockApartmentCountsOnce(){
 const client=await db.connect();
 try{
  await client.query("BEGIN");
  const marker=await client.query("SELECT 1 FROM activity_logs WHERE action='BLOCK_APARTMENT_COUNTS_20261225_B12_C12_V3' LIMIT 1");
  if(marker.rowCount){await client.query("COMMIT");return;}
  const archived=await client.query(
   "UPDATE apartments a SET active=false,deleted_at=COALESCE(a.deleted_at,NOW()) FROM blocks b WHERE b.id=a.block_id AND b.name IN ('B','C') AND a.flat_no>12 AND a.deleted_at IS NULL RETURNING b.name,a.flat_no"
  );
  const restored=await client.query("INSERT INTO apartments(block_id,flat_no,monthly_dues) SELECT b.id,n,2500 FROM blocks b CROSS JOIN generate_series(1,12) n WHERE b.name IN ('B','C') ON CONFLICT(block_id,flat_no) DO UPDATE SET active=true,deleted_at=NULL,monthly_dues=2500 WHERE apartments.deleted_at IS NOT NULL OR apartments.active=false RETURNING id");
  const counts=await client.query("SELECT b.name,COUNT(a.id) FILTER (WHERE a.deleted_at IS NULL)::int AS visible_count,COUNT(a.id) FILTER (WHERE a.deleted_at IS NULL AND a.active=true)::int AS active_count,array_agg(a.flat_no ORDER BY a.flat_no) FILTER (WHERE a.deleted_at IS NULL) AS flat_numbers FROM blocks b LEFT JOIN apartments a ON a.block_id=b.id GROUP BY b.name ORDER BY b.name");
  const details={block_counts:{A:16,B:12,C:12,D:16},archived_apartments:archived.rows,archived_count:archived.rowCount,restored_or_created_count:restored.rowCount,final_counts:counts.rows,historical_financial_records_preserved:true};
  await client.query("INSERT INTO activity_logs(user_id,action,entity_type,entity_id,details) VALUES(NULL,'BLOCK_APARTMENT_COUNTS_20261225_B12_C12_V3','apartments',NULL,$1)",[details]);
  await client.query("COMMIT");
  console.log("Blok daire sayıları doğrulandı:",JSON.stringify(counts.rows),"; arşivlenen fazla daire:",archived.rowCount,"; geri açılan/oluşturulan daire:",restored.rowCount);
 }catch(e){await client.query("ROLLBACK");throw e;}
 finally{client.release()}
}

async function importEmployeeDirectoryImageOnce(){
 const entries=[
  {full_name:"Abdullah Aydın",employee_type:"yonetici",job_title:"Yönetici",phone:"05427813267"},
  {full_name:"Fatih Yanar",employee_type:"yonetim_kurulu",job_title:"Yönetim Kurulu Üyesi",phone:"05319944641"},
  {full_name:"Muhammet Şahinler",employee_type:"yonetim_kurulu",job_title:"Yönetim Kurulu Üyesi",phone:"05334144172"},
  {full_name:"Hasan Özkan",employee_type:"yonetim_kurulu",job_title:"Yönetim Kurulu Üyesi",phone:"05444419472"},
  {full_name:"Müslüm Tekin",employee_type:"yonetim_kurulu",job_title:"Yönetim Kurulu Üyesi",phone:"05452285295"},
  {full_name:"Serkan Turan",employee_type:"denetim_kurulu",job_title:"Denetim Kurulu Üyesi",phone:"05077687272"},
  {full_name:"Abdülhamit Karaöz",employee_type:"personel",job_title:"Site Görevlisi",phone:"05442287396"}
 ];
 const client=await db.connect();
 try{
  await client.query("BEGIN");
  const marker=await client.query("SELECT 1 FROM activity_logs WHERE action='EMPLOYEE_DIRECTORY_IMAGE_IMPORT_20261225' LIMIT 1");
  if(marker.rowCount){await client.query("COMMIT");return;}
  let inserted=0,updated=0;
  for(const item of entries){
   const existing=await client.query("SELECT id,employee_type,job_title,phone FROM employees WHERE lower(trim(full_name))=lower(trim($1)) ORDER BY active DESC,id LIMIT 1",[item.full_name]);
   if(existing.rowCount){
    const old=existing.rows[0];
    await client.query("UPDATE employees SET employee_type=$1,job_title=$2,phone=$3 WHERE id=$4",[item.employee_type,item.job_title,item.phone,old.id]);
    updated++;
   }else{
    await client.query("INSERT INTO employees(full_name,employee_type,job_title,phone,monthly_salary,notes) VALUES($1,$2,$3,$4,0,$5)",[item.full_name,item.employee_type,item.job_title,item.phone,"Green Park 1 yönetim/personel iletişim panosundan eklendi."]);
    inserted++;
   }
  }
  await client.query("INSERT INTO activity_logs(user_id,action,entity_type,entity_id,details) VALUES(NULL,'EMPLOYEE_DIRECTORY_IMAGE_IMPORT_20261225','employees',NULL,$1)",[{inserted,updated,source:"Green Park 1 yönetim ve personel görseli"}]);
  await client.query("COMMIT");
  console.log("Yönetim/personel rehberi işlendi:",{inserted,updated});
 }catch(e){await client.query("ROLLBACK");throw e;}
 finally{client.release()}
}
async function normalizeSiteStaffDuplicateOnce(){
 const client=await db.connect();
 try{
  await client.query("BEGIN");
  const marker=await client.query("SELECT 1 FROM activity_logs WHERE action='NORMALIZE_SITE_STAFF_DUPLICATE_20261225' LIMIT 1");
  if(marker.rowCount){await client.query("COMMIT");return;}
  const rows=await client.query("SELECT id FROM employees WHERE phone='05442287396' AND lower(full_name) LIKE '%kara%z%' ORDER BY id");
  if(rows.rowCount>1){
   const keep=rows.rows[0].id,duplicates=rows.rows.slice(1).map(x=>x.id);
   await client.query("UPDATE employees SET full_name='Abdülhamit Karaöz',employee_type='personel',job_title='Site Görevlisi',phone='05442287396' WHERE id=$1",[keep]);
   await client.query("UPDATE employees SET active=false,notes=concat_ws(E'\\n',notes,'Aynı kişinin mükerrer kaydı; asıl kayıt korunmuştur.') WHERE id=ANY($1::bigint[])",[duplicates]);
  }
  await client.query("INSERT INTO activity_logs(user_id,action,entity_type,entity_id,details) VALUES(NULL,'NORMALIZE_SITE_STAFF_DUPLICATE_20261225','employees',NULL,$1)",[{canonical_phone:"05442287396",duplicate_rows_deactivated:Math.max(0,rows.rowCount-1)}]);
  await client.query("COMMIT");
 }catch(e){await client.query("ROLLBACK");throw e;}
 finally{client.release()}
}
async function importAidatWorkbookOnce(){
 const raw="H4sIAFZoLmsC/+2c3W4TyRaFX8XydSbq+q/irrqqwZbbyahtj+SMRsgMHh10go2ScGYkxDVvkKsoz5B3sPNeU21CCGCnyu7lGSQOV5iEteunv1W7VhretSdvJmcXr6ezi/P2k1/ftV+czn//7/PZ5PW0/aRt2wftP04nF89n8/YTUv9+Pj97fjp5MT0NXz2Zvn41C98x/3M2Pfv0V26vbW6PWrbXOx6PjsJXL6azyezi7suzt6enB+03/5nP6u/NBDNGZIoI0n5/8FhtmlS76vpfQu3B4nJ5vbgaxopzznUmJMkixVlS8UHRX950wsS78VmLjCqaaRopzJMKLy77RdVaXPoiWlhQzmWmVKyw+LowOWz1JhdfV7adfjFsjW3Y8yq+2EIYEapHSsu00q7o27LVvb3u9qKrTVUmORM8UlmlVQ6T7Sxvjsqw5nZ5UxaD5U187lQIKaLLrtNG0LGD8JQvLk969ijhGSfE8Ghp83Vpurb0oKhC0dZwVMVLh+dMa0WjpUmWVnuPC09I2hBs7kdVZU9sL3A+OB7HQTdaGZPF7I3QtPoB9NrgclvGH3vBiTKMxef+jb2x9bUXV4NycdUPm3+0+BBdeSoo5ULHcCc8rfpgcVUW436Y/OfHALb7InEFRh3b7xd+H0OQaUN4aof1ITO2R3HHZcSYYPd8zcOXP3qur3edp93K1mZ/0iuOhnHPFZIxrXikNk2rXfSrolW4lPU24ZmT0kTqsrS6/cP6UA9e+6EI6x53PBHaGb72eM0fPdc3nzR5MRyuRnB54uuxJOy65FoSEhuDSHe8srShrxn7eGPDqdKEUakixWVa8Y8HXdK+h5pGa8MihVVa4afWl916zYeLqyreYDBOMi6i267Tiv9S+Bq04+qZjXq80FqKjMSmbdLc5c7XWj07PrLRaYfzhTOpo9P+9nzf8wGTP360r69eVK6+tpTLm+PldTmKGxxh4ZcWsfL0ny7vdvD2olcV/STQ6sKUr726uB2MvV+srhDDopdgr0wqSSnhKlI71dyLwWhYt7LPRvHzTEumwmkaK53o7K7mLDDeLX33JPqkCxIwW9vCux0cPRB2V7tvT+IXRlUbG+OR2lsZ+ri4vQ4NfPxRY0Kvb2DdDp6e23BnaaUdolxQoaWiOlJap047cF22noXD5OduQucWnJUEU5ckUj7R1j9e0yFNq9vF2Af19EMHMbS31/GzVApmxLpMxu1i658PlSSLCRtPtaAm6quJtr7qmjBL77fP4op+UbaGtuok5ASUE22IYpHCaUFcQC3cVBJLh34xnCeKkkjptBiuqLwtWwG3Z/F4gEmqSbgsmEjltBzu/nqYeFtgXIa2UVIVqS7+jVzK75DJDW1nULePt9dFQi4lVDhSMx4pnRjKDUbhcfvo7SlPnGRaM81iK6+3iUEHdvEhnsrwcEMNneu6ttXvkMc9Ha3yuFUjUXX78eNcsnA9jNtLYiRXdU9suC1UQ5twmofLigpTj5VOjOJwDbPfKYkbDYbB48Kux7eccUYIpzGXSQ3iOnZc3aUCaU0ck1Ks2tfYABKzuHzVv1Utv7xxZZFg75rwtZGM3yWFK/qV7YQesszDxtv44huWUcmjc08M4D7+sKU3qoZ5SjcjTLB5U/P2W/jz6dmr+cvz9pN3bRrG9FOm4z9xm7yev51dhHM3aB0GKt9MXr188Ols+r9X87fnz19OX4Rvyg6z6I/RsIIMLcjRggItKNGCCi2o0YIGLVifL2BFOCsEDguB00LguBA4LwQBTI62xRxtiznaFnO0LeYbbJFkWfZZ8P7TloLwXVZoQY0WNPAHO4MrwlmB2KJD4+zQODs0zg6Ns0N3OQ6Ns0Pj7NA4OzTODo6zg+Ps4Dh7NM4ejbNH4+zROHs0zh6Ns0fj7NE4ezTOHo6zh+Ps94wznBYCx4XAednp0vLbwV2uY7bIdTL5oPm+/9Qg14EIMrQgRwsKtKBECyq0oEYLGrTgFxaJUYSzQuCwEDgtBI4LgfNCEMDkaFvM0baYo20xR9viP5frQEao0IIaLWjgD3YGV4SzArFFh8bZoXF2aJwdGmeH7nIcGmeHxtmhcXZonB0cZwfH2cFx9micPRpnj8bZo3H2aJw9GmePxtmjcfZonD0cZw/H2e8ZZzgtBI4LgfOy06XlU65DsvRch9FMHWb8kzqjpGmw841i/bFRsgNS5HBFAVeUEUXeKN5BSWq8pIEv5UO7RI2SPEZO1jjmgQ2T7UGT70FT7EETg1Ce5pdN4x7UCBlekuMlH4Y+VJrDTN6nPvcfd499UKNUeEmNcLd8C78UzcIfGDibyRFMNo1/dmTRpbZC6ZN2eLxdMt5NEyDUIAWiq3R4uB0ebgeH223TDPFmWdDXmsQ0DoNgw8TA4/GIezziHn+CezzjfpsbD28UDaEkFYJIj7/xeDzkfg9HuE+kvHFCBNocsgd2yB7gIXugZ8frzn1URLZ4BYiJhznUp08NXgGCCLKNgiJr/AoQZIRfvPWVAUYo0YIKLajRggYt+OVbkhBFskmx+fs/ADkGny+HK8JJIbLpIm7+F12N1Shgtpv/ORdCkKMFBVpQogUVWlCjBQ1aEGKFOdYKc6wVuiSKt5iuQ4PskkBu/LYPZHgCOjwJVVPoyWq0oEELbua3+Us+mAEiAPHoa4lHX0t80rWk8Rs+kOEJ9I5ItKBCC2q0oGmKnYefwh57Cvs9U8zgihyuCCeF7ILKfWBDdw1ssGkNNqrB5jTYkAab0GDjGWw2gw1mwKnMDxXJgPMYcBjzAyUx2BgGm8FgAxhs+oKNXrC5CzZ0AScuP1Lcgs1avueg5cdJWbARCzZf+b7DFXCygo1VsJnK9xyoYNMUbJSCzVGwIcr/E5QmCQo4PgFnJ+DgBJyabIxM3h+0z+dvz35f3UWWN371P/3n5fFgdPjX6flf7fd/A0401oVVdAAA";
 const payload=JSON.parse(require("zlib").gunzipSync(Buffer.from(raw,"base64")).toString("utf8"));
 const residents=payload.apartments||[],periods=payload.periods||{};
 if(residents.length!==56||Object.keys(periods).length!==5)throw new Error("Aidat Excel aktarımı doğrulaması başarısız: 56 daire ve 5 dönem bekleniyor.");
 const client=await db.connect();
 try{
  await client.query("BEGIN");
  const marker=await client.query("SELECT 1 FROM activity_logs WHERE action='AIDAT_WORKBOOK_IMPORT_20261225' LIMIT 1");
  if(marker.rowCount){await client.query("COMMIT");return;}
  const blocks=(await client.query("SELECT id,name FROM blocks")).rows;
  const blockMap=new Map(blocks.map(b=>[String(b.name).trim().toLocaleUpperCase("tr-TR"),Number(b.id)]));
  const apartmentMap=new Map();
  for(const item of residents){
   const blockName=String(item.block_name||"").trim().toLocaleUpperCase("tr-TR");
   const blockId=blockMap.get(blockName),flatNo=Number(item.flat_no);
   if(!blockId||!Number.isInteger(flatNo)||flatNo<1||flatNo>blockApartmentLimit(blockName)||!String(item.owner_name||"").trim()){
    throw new Error("Aidat Excel sakin listesinde blok, daire veya isim hatası.");
   }
   const q=await client.query(
    "INSERT INTO apartments(block_id,flat_no,floor_label,owner_name,tenant_name,phone,monthly_dues) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(block_id,flat_no) DO UPDATE SET floor_label=EXCLUDED.floor_label,owner_name=EXCLUDED.owner_name,tenant_name=EXCLUDED.tenant_name,phone=EXCLUDED.phone,monthly_dues=EXCLUDED.monthly_dues,active=true,deleted_at=NULL RETURNING id",
    [blockId,flatNo,clean(item.floor_label)||null,clean(item.owner_name)||null,clean(item.tenant_name)||null,clean(item.phone)||null,fixedDuesRate(blockName,flatNo)]
   );
   apartmentMap.set(blockName+":"+flatNo,q.rows[0].id);
  }
  let chargeCount=0,paymentCount=0,advanceCount=0;
  for(const [period,rows] of Object.entries(periods)){
   if(!/^2026-(0[8-9]|1[0-2])$/.test(period)||!Array.isArray(rows)||rows.length!==56)throw new Error("Aidat Excel dönem doğrulaması başarısız: "+period);
   const paymentDate=period+"-01";
   for(const item of rows){
    const blockName=String(item.block_name||"").trim().toLocaleUpperCase("tr-TR"),flatNo=Number(item.flat_no);
    const apartmentId=apartmentMap.get(blockName+":"+flatNo);
    const amount=Number(item.amount),paid=Number(item.paid),previousDebt=Number(item.previous_debt||0);
    if(!apartmentId||!Number.isFinite(amount)||amount<0||!Number.isFinite(paid)||paid<0||!Number.isFinite(previousDebt)||previousDebt<0)throw new Error("Aidat tutarı geçersiz: "+period+" "+blockName+" "+flatNo);
    const cap=amount+previousDebt;
    const charge=await client.query(
     "INSERT INTO dues_charges(apartment_id,period,amount,description) VALUES($1,$2::date,$3,'Aidat Excel aktarımı') ON CONFLICT(apartment_id,period) DO UPDATE SET amount=EXCLUDED.amount,description=EXCLUDED.description RETURNING id",
     [apartmentId,paymentDate,amount]
    );
    chargeCount++;
    const existing=await client.query("SELECT COALESCE(SUM(amount),0)::numeric(12,2) paid FROM dues_payments WHERE charge_id=$1",[charge.rows[0].id]);
    const existingPaid=Number(existing.rows[0].paid||0);
    const targetApplied=Math.min(paid,cap),targetAdvance=Math.max(0,paid-cap);
    const existingApplied=Math.min(existingPaid,cap),existingAdvance=Math.max(0,existingPaid-cap);
    const addApplied=Math.max(0,Math.round((targetApplied-existingApplied)*100)/100);
    const addAdvance=Math.max(0,Math.round((targetAdvance-existingAdvance)*100)/100);
    if(addApplied>0.005){
     const tx=await client.query(
      "INSERT INTO transactions(apartment_id,kind,category,description,amount,transaction_date,created_by) VALUES($1,'income','Aidat Tahsilatı',$2,$3,$4::date,NULL) RETURNING id",
      [apartmentId,"Aidat tahsilatı "+period+" · Excel aktarımı",addApplied,paymentDate]
     );
     await client.query(
      "INSERT INTO dues_payments(charge_id,apartment_id,amount,payment_date,method,notes,transaction_id,created_by) VALUES($1,$2,$3,$4::date,'Excel aktarımı',$5,$6,NULL)",
      [charge.rows[0].id,apartmentId,addApplied,paymentDate,"Excel aylık toplamı; kesin tahsilat günü kaynak dosyada belirtilmemiş.",tx.rows[0].id]
     );
     paymentCount++;
    }
    if(addAdvance>0.005){
     await client.query(
      "INSERT INTO transactions(apartment_id,kind,category,description,amount,transaction_date,created_by) VALUES($1,'income','Aidat Avansı',$2,$3,$4::date,NULL)",
      [apartmentId,"Aidat avansı "+period+" · Excel aktarımı",addAdvance,paymentDate]
     );
     advanceCount++;
    }
   }
  }
  const details={source:payload.source,apartments_updated:residents.length,periods:Object.keys(periods),charges_processed:chargeCount,payment_records_added:paymentCount,advance_records_added:advanceCount,source_payment_dates_are_month_only:true};
  await client.query("INSERT INTO activity_logs(user_id,action,entity_type,entity_id,details) VALUES(NULL,'AIDAT_WORKBOOK_IMPORT_20261225','dues',NULL,$1)",[details]);
  await client.query("COMMIT");
  console.log("Aidat Excel aktarımı tamamlandı:",JSON.stringify(details));
 }catch(e){await client.query("ROLLBACK");throw e;}
 finally{client.release()}
}
async function applyFixedDuesTariffOnce(){
 const client=await db.connect();
 try{
  await client.query("BEGIN");
  const marker=await client.query("SELECT 1 FROM activity_logs WHERE action='FIXED_DUES_TARIFF_FROM_202612' LIMIT 1");
  if(marker.rowCount){await client.query("COMMIT");return;}
  const apartments=await client.query("UPDATE apartments a SET monthly_dues=CASE WHEN b.name IN ('A','D') AND a.flat_no BETWEEN 1 AND 4 THEN 2350 ELSE 2500 END FROM blocks b WHERE b.id=a.block_id AND a.deleted_at IS NULL RETURNING a.id");
  const charges=await client.query("UPDATE dues_charges c SET amount=GREATEST(CASE WHEN b.name IN ('A','D') AND a.flat_no BETWEEN 1 AND 4 THEN 2350 ELSE 2500 END,COALESCE((SELECT SUM(dp.amount) FROM dues_payments dp WHERE dp.charge_id=c.id),0)),description='Aylık aidat · Sabit tarife' FROM apartments a JOIN blocks b ON b.id=a.block_id WHERE c.apartment_id=a.id AND c.period>=DATE '2026-12-01' AND a.deleted_at IS NULL RETURNING c.id");
  const details={effective_from:"2026-12",standard_amount:2500,reduced_amount:2350,reduced_apartments:["A Blok 1-4","D Blok 1-4"],apartments_updated:apartments.rowCount,period_charges_updated:charges.rowCount,paid_amounts_preserved:true};
  await client.query("INSERT INTO activity_logs(user_id,action,entity_type,entity_id,details) VALUES(NULL,'FIXED_DUES_TARIFF_FROM_202612','dues',NULL,$1)",[details]);
  await client.query("COMMIT");
  console.log("Sabit aidat tarifesi uygulandı:",apartments.rowCount,"daire,",charges.rowCount,"Aralık 2026 ve sonrası tahakkuk; normal 2500 TL, A/D Blok 1-4 2350 TL.");
 }catch(e){await client.query("ROLLBACK");throw e;}
 finally{client.release()}
}
async function importResidentDirectoryOnce(){
 const raw=process.env.GP_RESIDENT_ROSTER_JSON;
 if(!raw)return;
 const entries=JSON.parse(require("zlib").gunzipSync(Buffer.from(raw,"base64")).toString("utf8"));
 if(!Array.isArray(entries)||entries.length!==56)throw new Error("Sakin rehberi doğrulaması başarısız: 56 kayıt bekleniyor.");
 const client=await db.connect();
 try{
  await client.query("BEGIN");
  const marker=await client.query("SELECT 1 FROM activity_logs WHERE action='RESIDENT_DIRECTORY_IMPORT_20261224' LIMIT 1");
  if(marker.rowCount){await client.query("COMMIT");return;}
  const blocks=(await client.query("SELECT id,name FROM blocks")).rows;
  const blockMap=new Map(blocks.map(b=>[String(b.name).trim().toLocaleUpperCase("tr-TR"),Number(b.id)]));
  const seen=new Set();
  let processed=0;
  for(const item of entries){
   const blockName=String(item.block_name||"").trim().toLocaleUpperCase("tr-TR");
   const blockId=blockMap.get(blockName),flatNo=Number(item.flat_no);
   if(!blockId||!Number.isInteger(flatNo)||flatNo<1||flatNo>blockApartmentLimit(blockName)||!String(item.owner_name||item.tenant_name||"").trim()){
    throw new Error("Sakin rehberinde blok, daire veya isim bilgisi hatalı.");
   }
   const key=blockId+":"+flatNo;
   if(seen.has(key))throw new Error("Sakin rehberinde yinelenen daire: "+blockName+" "+flatNo);
   seen.add(key);
   await client.query(
    "INSERT INTO apartments(block_id,flat_no,floor_label,owner_name,tenant_name,phone) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(block_id,flat_no) DO UPDATE SET floor_label=EXCLUDED.floor_label,owner_name=EXCLUDED.owner_name,tenant_name=EXCLUDED.tenant_name,phone=EXCLUDED.phone,active=true,deleted_at=NULL",
    [blockId,flatNo,clean(item.floor_label)||null,clean(item.owner_name)||null,clean(item.tenant_name)||null,clean(item.phone)||null]
   );
   processed++;
  }
  await client.query("INSERT INTO activity_logs(user_id,action,entity_type,entity_id,details) VALUES(NULL,'RESIDENT_DIRECTORY_IMPORT_20261224','apartments',NULL,$1)",[{count:processed,source:"Green Park 1 sakin ve telefon rehberi"}]);
  await client.query("COMMIT");
  console.log("Green Park 1 sakin rehberi içe aktarıldı:",processed);
 }catch(e){
  await client.query("ROLLBACK");
  throw e;
 }finally{client.release()}
}
async function importIncomeExpenseWorkbookOnce(){
 const raw=[process.env.GP_INCOME_EXPENSE_JSON_1,process.env.GP_INCOME_EXPENSE_JSON_2,process.env.GP_INCOME_EXPENSE_JSON_3,process.env.GP_INCOME_EXPENSE_JSON_4,process.env.GP_INCOME_EXPENSE_JSON_5,process.env.GP_INCOME_EXPENSE_JSON_6,process.env.GP_INCOME_EXPENSE_JSON_7,process.env.GP_INCOME_EXPENSE_JSON_8].join("");
 if(!raw)return;
 const payload=JSON.parse(require("zlib").gunzipSync(Buffer.from(raw,"base64")).toString("utf8"));
 const actuals=payload.actuals||[],plans=payload.plans||[];
 if(actuals.length!==77||plans.length!==48)throw new Error("Gelir-gider Excel içe aktarma doğrulaması başarısız.");
 const actualTotal=actuals.reduce((s,x)=>s+Number(x.amount||0),0);
 const planTotal=plans.reduce((s,x)=>s+Number(x.amount||0),0);
 if(Math.abs(actualTotal-547584.96)>0.01||Math.abs(planTotal-804000)>0.01)throw new Error("Gelir-gider Excel toplam kontrolü başarısız.");
 const client=await db.connect();
 try{
  await client.query("BEGIN");
  const marker=await client.query("SELECT 1 FROM activity_logs WHERE action='INCOME_EXPENSE_IMPORT_20261224' LIMIT 1");
  if(marker.rowCount){await client.query("COMMIT");return;}
  let insertedActual=0,insertedPlans=0;
  for(const item of actuals){
   const exists=await client.query(
    "SELECT 1 FROM transactions WHERE kind='expense' AND transaction_date=$1::date AND category=$2 AND description=$3 AND amount=$4 LIMIT 1",
    [item.date,item.category,item.description,item.amount]
   );
   if(exists.rowCount)continue;
   await client.query(
    "INSERT INTO transactions(kind,category,description,amount,transaction_date,created_by) VALUES('expense',$1,$2,$3,$4,NULL)",
    [item.category,item.description,item.amount,item.date]
   );
   insertedActual++;
  }
  for(const item of plans){
   const q=await client.query(
    "INSERT INTO planned_cash_items(period,kind,category,title,description,amount,payment_method,source,import_key) VALUES($1,'expense',$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(import_key) DO NOTHING RETURNING id",
    [item.period,item.category,item.title,item.description,item.amount,item.method,"AYLIK GELİR-GİDER TABLOSU.xlsx",item.import_key]
   );
   if(q.rowCount)insertedPlans++;
  }
  await client.query(
   "INSERT INTO activity_logs(user_id,action,entity_type,entity_id,details) VALUES(NULL,'INCOME_EXPENSE_IMPORT_20261224','cash',NULL,$1)",
   [{actual_count:insertedActual,actual_total:actualTotal,planned_count:insertedPlans,planned_total:planTotal,source:"AYLIK GELİR-GİDER TABLOSU.xlsx"}]
  );
  await client.query("COMMIT");
  console.log("Gelir-gider Excel aktarıldı:",insertedActual,"gerçekleşmiş gider,",insertedPlans,"planlanan gider.");
 }catch(e){
  await client.query("ROLLBACK");
  throw e;
 }finally{client.release()}
}
(async()=>{
 await db.query(fs.readFileSync(path.join(__dirname,"schema.sql"),"utf8"));
 await db.query("ALTER TABLE employees ADD COLUMN IF NOT EXISTS employee_type TEXT NOT NULL DEFAULT 'personel'");
 await db.query("ALTER TABLE site_notices ADD COLUMN IF NOT EXISTS pdf_data BYTEA");
 await db.query("ALTER TABLE site_notices ADD COLUMN IF NOT EXISTS pdf_name TEXT");
 const hash=await bcrypt.hash(process.env.ADMIN_PASSWORD,12);
 await db.query("INSERT INTO app_users(username,password_hash) VALUES($1,$2) ON CONFLICT(username) DO NOTHING",[process.env.ADMIN_USERNAME,hash]);
 await importResidentDirectoryOnce();
 await importEmployeeDirectoryImageOnce();
 await normalizeSiteStaffDuplicateOnce();
 await importIncomeExpenseWorkbookOnce();
 await applyBlockApartmentCountsOnce();
 await applyFixedDuesTariffOnce();
 await importAidatWorkbookOnce();
 app.listen(process.env.PORT||3000,()=>console.log("Green Park 1 Yönetim çalışıyor"));
})().catch(e=>{console.error(e);process.exit(1)});
