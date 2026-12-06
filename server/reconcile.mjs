import {DatabaseSync} from 'node:sqlite';
import {resolve} from 'node:path';
export function reconcile(db){
 const issues=[];
 for(const wallet of db.prepare('SELECT user_id,balance FROM wallet_accounts').iterate()){
  const entries=db.prepare('SELECT delta,balance_after FROM wallet_ledger WHERE user_id=? ORDER BY rowid').all(wallet.user_id);
  if(entries.length){let expected=entries[0].balance_after-entries[0].delta;for(const entry of entries){expected+=entry.delta;if(expected!==entry.balance_after)issues.push({type:'ledger-chain',userId:wallet.user_id});}if(expected!==wallet.balance)issues.push({type:'wallet-balance',userId:wallet.user_id,expected,actual:wallet.balance});}
  else if(wallet.balance!==0)issues.push({type:'opening-balance-unrecorded',userId:wallet.user_id});
 }
 for(const row of db.prepare('SELECT id,user_id,amount,status,reference FROM withdrawal_requests').iterate()){
  const debit=db.prepare('SELECT delta FROM wallet_ledger WHERE operation_key=?').get('withdrawal:'+row.id);if(!debit||debit.delta!==-row.amount)issues.push({type:'withdrawal-hold',id:row.id});
  const refund=db.prepare('SELECT delta FROM wallet_ledger WHERE operation_key=?').get('withdrawal-refund:'+row.id);if((row.status==='cancelled'&&refund?.delta!==row.amount)||(row.status!=='cancelled'&&refund))issues.push({type:'withdrawal-refund',id:row.id});
  if(row.status==='confirmed'&&!row.reference)issues.push({type:'withdrawal-reference',id:row.id});
 }
 for(const row of db.prepare('SELECT i.id,i.amount,COALESCE(SUM(p.amount),0) AS paid FROM loan_installments i LEFT JOIN loan_payments p ON p.installment_id=i.id GROUP BY i.id HAVING paid>i.amount').iterate())issues.push({type:'installment-overpaid',id:row.id});
 return {checkedAt:new Date().toISOString(),ok:issues.length===0,issues};
}
if(process.argv[1]&&resolve(process.argv[1])===resolve(new URL(import.meta.url).pathname)){let db;try{db=new DatabaseSync(resolve(process.env.DATABASE_PATH||'server/data/app.sqlite'),{readOnly:true});const result=reconcile(db);console.log(JSON.stringify(result,null,2));if(!result.ok)process.exitCode=2;}catch(error){console.error(error.message);process.exitCode=1;}finally{db?.close();}}
