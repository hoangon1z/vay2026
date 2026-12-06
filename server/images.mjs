import sharp from 'sharp';
import {validImage} from './profile-validation.mjs';
sharp.concurrency(1);sharp.cache({memory:32,files:0,items:20});
let processing=0;
export async function sanitizeImage(value,{signature=false}={}){
 if(!validImage(value,signature)){const error=new Error('Định dạng ảnh không hợp lệ.');error.status=400;throw error;}
 if(processing>=2){const error=new Error('Hệ thống đang xử lý ảnh. Vui lòng thử lại sau.');error.status=503;throw error;}
 processing++;
 try{
  const match=/^data:image\/(png|jpeg|webp);base64,(.*)$/.exec(value);
  let pipeline=sharp(Buffer.from(match[2],'base64'),{limitInputPixels:20000000,failOn:'warning'});
  const metadata=await pipeline.metadata();if(!['png','jpeg','webp'].includes(metadata.format)||(metadata.pages||1)>1)throw new Error('Unsupported image');
  pipeline=pipeline.rotate().resize({width:signature?1200:2400,height:signature?480:2400,fit:'inside',withoutEnlargement:true});
  const output=await pipeline.toFormat(match[1],match[1]==='jpeg'?{quality:90}:{}).toBuffer();
  if(output.length>(signature?1024*1024:3*1024*1024))throw new Error('Image too large after processing');
  return `data:image/${match[1]};base64,${output.toString('base64')}`;
 }catch(cause){const error=new Error('Ảnh bị lỗi, quá lớn hoặc không được hỗ trợ. Vui lòng chọn ảnh khác.',{cause});error.status=400;throw error;}finally{processing--;}
}
export async function sanitizeProfile(kind,data){const result={...data};for(const key of kind==='image'?['front','back','selfie']:kind==='signature'?['signature']:[])if(result[key])result[key]=await sanitizeImage(result[key],{signature:key==='signature'});return result;}
