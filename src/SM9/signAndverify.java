package SM9;
import com.webservice.*;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;

import com.sgcc.Util;
import SM9.Interactive;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;
public class signAndverify {
	//===================================全局变量开始======================================
	private static String ks_global="";//全局变量  签名主私钥
	private static String pubs_global="";//全局变量  签名主公钥
	private static String ke_global="";//全局变量  加解密主私钥
	private static String pube_global="";//全局变量  加解密主公钥
	private static String ds_global="";//全局变量 用户签名私钥
	private static String de_global="";//全局变量 用户加解密私钥
	
	private static String id_global="";//全局变量 用户id
	private static String paindata_global="";//全局变量 明文数据
	private static String ciphdata_global="";//全局变量 密文数据
	//===================================全局变量结束=======================================
	/**
	 * 签名验签函数测试
	 * 
	 * @param 无
	 *            
	 * @
	 */
	public static void test() {
		//生成签名主密钥对
		sg_genkey_s_lib();
		//生成用户签名私钥
		id_global=Util.GetRandom(30);
		sg_userkeygen_s_lib(id_global,  ks_global);
		//加密解密异常流程测试开始---------
		Sign(175);
		//1、签名错误，验证签名失败
		//动态库验证webservice签名
		int pubslen=pubs_global.length()/2;
		int idlen=id_global.length()/2;
		int datalen=paindata_global.length()/2;
		String verifydata=Util.GetRandom(96);
		int verifydatalen=verifydata.length()/2;
    	Util.println("SM9数据验证签名,入参id："+id_global);
    	Util.println("SM9数据验证签名,入参idlen："+idlen);
    	Util.println("SM9数据验证签名,入参pubs_global："+pubs_global);
    	Util.println("SM9数据验证签名,入参pubs_globallen："+pubslen);
    	Util.println("SM9数据验证签名,入参data："+paindata_global);
    	Util.println("SM9数据验证签名,入参datalen："+datalen);
    	Util.println("SM9数据验证签名,入参verifydata："+verifydata);
    	Util.println("SM9数据验证签名,入参verifydatalen："+verifydatalen);
    	
    	byte[] id_b=Util.TwoHexStr2Byte(id_global);
    	byte[] pubs_b=Util.TwoHexStr2Byte(pubs_global);
    	byte[] data_b=Util.TwoHexStr2Byte(paindata_global);
    	byte[] verifydata_b=Util.TwoHexStr2Byte(verifydata);
    	
    	int outflag=CLibrary.SM9.sg_verify(id_b, idlen,pubs_b,pubslen,data_b, datalen,verifydata_b, verifydatalen);
    	if (outflag!=0) {
			Util.println("库文件SM9数据签名验证失败！签名错误错误码："+outflag,"RED");
			//return;
		}
		//加密解密异常流程测试结束---------
		//数据遍历测试开始
		//生成id随机数
		for (int i = 1; i < 1985; i++) {
			
			Util.println("=============SM9签名验签函数数据遍历测试，测试数据长度为："+i);
			id_global=Util.GetRandom(i);
			//根据用户id生成用户解密私钥
			sg_userkeygen_s_lib(id_global,  ks_global);
			//签名测试
			Sign(i);
			//验签测试
			Verify(i);
		}
	}
	/**
	 * 内部接口--生成SM9签名主密钥对--库版本
	 * 	 调用库产生SM9签名主密钥对，便于其他接口使用
	 * 
	 * @param 无
	 *            
	 * @return 无
	 * 通过全局变量string类型 ks_global,pubs_global返回结果
	 */
	private static void sg_genkey_s_lib() {
		Pointer pubs=new Memory(10000);//开辟签名公钥空间
		IntByReference pubslen=new IntByReference();//定义签名公钥长度指针
		pubslen.setValue(128);//公钥长度赋初值128
		Pointer ks=new Memory(10000);//开辟签名私钥空间
		IntByReference kslen=new IntByReference();//定义签名私钥长度指针
		kslen.setValue(32);//私钥长度赋初值32
		
		int outflag=CLibrary.SM9.sg_genkey_s(pubs, pubslen, ks, kslen);//调用库接口
    	if (outflag!=1) {
			Util.println("生成SM9签名主密钥对失败！错误码："+outflag);
			return;
		}

    	ks_global=Util.byteToHex(ks.getByteArray(0, kslen.getValue()));//私钥出参由byte字节数组转化为16进制字符串
    	pubs_global=Util.byteToHex(pubs.getByteArray(0, pubslen.getValue()));//公钥出参由byte字节数组转化为16进制字符串
    	Util.println("生成SM9签名主密钥对成功！签名主公钥："+pubs_global);
    	Util.println("生成SM9签名主密钥对成功！签名主私钥："+ks_global);
    	
    	long pubs_p=Pointer.nativeValue(pubs);//释放pointer空间
    	Native.free(pubs_p);
    	Pointer.nativeValue(pubs, 0);
    	
    	long ks_p=Pointer.nativeValue(ks);//释放pointer空间
    	Native.free(ks_p);
    	Pointer.nativeValue(ks, 0);
    	
	}
	/**
	 * 内部接口--生成SM9用户签名私钥--库版本
	 * 调用库产生SM9用户签名私钥，便于其他接口使用
	 * @param id 用户标识。
	 * @param ks 签名主私钥。
	 * 
	 * @return 无   通过string型全局变量ds_global返回用户签名私钥
	 */
	public static void sg_userkeygen_s_lib(String id,String ks) {
    	
    	//调用动态库，生成SM9用户签名私钥
    	//定义入参
    	int idlen=id.length()/2;
    	byte hid=(byte)Integer.parseInt("01");

    	int kslen=ks.length()/2;
    	
    	//定义出参
    	Pointer ds=new Memory(10000);
    	IntByReference dslen=new IntByReference();
    	dslen.setValue(64);
    	
    	Util.println("生成SM9用户签名私钥,入参id："+id);
    	Util.println("生成SM9用户签名私钥,入参idlen："+idlen);
    	Util.println("生成SM9用户签名私钥,入参hid："+hid);
    	Util.println("生成SM9用户签名私钥,入参ks："+ks);
    	Util.println("生成SM9用户签名私钥,入参kslen："+kslen);
    	
    	byte[] id_b=Util.TwoHexStr2Byte(id);//16进制字符串转字节数组
    	byte[] ks_b=Util.TwoHexStr2Byte(ks);//16进制字符串转字节数组
    	
    	int outflag=CLibrary.SM9.sg_userkeygen_s(id_b, idlen, hid, ks_b, kslen, ds, dslen);
    	if (outflag!=1) {
			Util.println("生成SM9用户签名私钥失败！错误码："+outflag);
			return;
		}
    	
    	String ds_str=Util.byteToHex(ds.getByteArray(0,dslen.getValue()));//用户私钥出参由byte字节数组转化为16进制字符串
    	Util.println("库文件生成SM9用户签名私钥成功！签名私钥："+ds_str);
    	//与ws生产用户私钥比较
    	
		String web_data_out=WS.sm9_userkeygen_s(id, Integer.toString(idlen),ks, Integer.toString(kslen));
    	String[] web_data_out_list=web_data_out.split("\\|");
    	//如果返回值数组第一个值不为1（成功），返回失败码，并退出
    	if (!web_data_out_list[0].equals("1")) {
			Util.println("webservice SM9生成用户私钥失败！错误码："+web_data_out_list[0]);
			return;
		}
    	
    	Util.println("webservice SM9生成用户私钥成功！用户私钥："+web_data_out_list[1]);
    	if (!web_data_out_list[1].equals(ds_str)) {
			Util.println("webservice生成SM9用户签名私钥与库文件生成的不一致！");
			return;
		}
    	Util.println("webservice生成SM9用户签名私钥与库文件生成的一致！");
    	ds_global=ds_str;//赋值到全局变量
    	
    	long ds_p=Pointer.nativeValue(ds);//释放pointer空间
    	Native.free(ds_p);
    	Pointer.nativeValue(ds, 0);
    	return;
	}
	/**
	 * SM9数据签名
	 * 	      调用库接口进行签名，通过webservice接口进行验签，验签成功函数接口正确
	 * 
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void Sign(int datalen){

    	//调用动态库，进行签名计算
    	//定义入参
    	int idlen=id_global.length()/2;
    	String pubs=pubs_global;
    	int pubslen=pubs_global.length()/2;
    	int dslen=ds_global.length()/2;
    	String data=Util.GetRandom(datalen);
    			    	
    	//定义出参
    	Pointer cipher=new Memory(10000);
    	IntByReference cipherlen=new IntByReference();
    	cipherlen.setValue(10000);
    	
    	Util.println("SM9数据签名,入参pubs："+pubs_global);
    	Util.println("SM9数据签名,入参pubslen："+pubslen);
    	Util.println("SM9数据签名,入参ds："+ds_global);
    	Util.println("SM9数据签名,入参dslen："+dslen);
    	Util.println("SM9数据签名,入参data："+data);
    	Util.println("SM9数据签名,入参datalen："+datalen);
    	
    	byte[] ds_b=Util.TwoHexStr2Byte(ds_global);
    	byte[] pubs_b=Util.TwoHexStr2Byte(pubs_global);
    	byte[] data_b=Util.TwoHexStr2Byte(data);
    	
    	int outflag=CLibrary.SM9.sg_sign(pubs_b,pubslen,ds_b, dslen,data_b, datalen,cipher, cipherlen);
    	if (outflag!=1) {
			Util.println("库文件SM9数据签名失败！错误码："+outflag);
			return;
		}
    	
    	String cipher_str=Util.byteToHex(cipher.getByteArray(0,cipherlen.getValue()));
    	Util.println("库文件SM9数据签名成功！密文："+cipher_str);
    	int cipher_strlen=cipher_str.length()/2;
/*    	//临时测试----------
    	//动态库dll自己验证签名
    	Util.println("SM9数据验证签名,入参id："+id);
    	Util.println("SM9数据验证签名,入参idlen："+idlen);
    	Util.println("SM9数据验证签名,入参pubs_global："+pubs_global);
    	Util.println("SM9数据验证签名,入参pubs_globallen："+pubslen);
    	Util.println("SM9数据验证签名,入参data："+data);
    	Util.println("SM9数据验证签名,入参datalen："+datalen);
    	Util.println("SM9数据验证签名,入参cipher_str："+cipher_str);
    	Util.println("SM9数据验证签名,入参cipher_strlen："+cipher_strlen);
    	
    	byte[] id_b=Util.TwoHexStr2Byte(id);
    	//byte[] pubs_b=Util.TwoHexStr2Byte(pubs_global);
    	//byte[] data_b=Util.TwoHexStr2Byte(data);
    	byte[] verifydata_b=Util.TwoHexStr2Byte(cipher_str);
    	
    	int outflag11=CLibrary.SM9.sg_verify(id_b, idlen,pubs_b,pubslen,data_b, datalen,verifydata_b, cipher_strlen);
    	if (outflag11!=1) {
			Util.println("库文件SM9数据签名验证失败！错误码："+outflag11);
			//return;
		}

    	Util.println("库文件SM9数据签名验证成功！返回："+outflag11);

 */   	//临时测试结束--------
    	//webservice,进行验签
		
		Util.println("wsSM9数据验签,入参id："+id_global);
    	Util.println("wsSM9数据验签,入参idlen："+idlen);
    	Util.println("wsSM9数据验签,入参bs："+pubs);
    	Util.println("wsSM9数据验签,入参bslen："+pubslen);
    	Util.println("wsSM9数据验签,入参data："+data);
    	Util.println("wsSM9数据验签,入参datalen："+datalen);	
    	Util.println("wsSM9数据验签,入参cipher_str："+cipher_str);
    	Util.println("wsSM9数据验签,入参cipherlen："+cipher_strlen);
    	String web_Data_out=WS.sm9_verify(id_global, Integer.toString(idlen), pubs, Integer.toString(pubslen), data,Integer.toString(datalen),cipher_str, Integer.toString(cipher_strlen));
    	String[] web_Data_out_list=web_Data_out.split("\\|");
    	//如果返回值数组第一个值不为1（成功），返回失败码，并退出
    	if (!web_Data_out_list[0].equals("1")) {
			Util.println("webservice SM9验签失败！错误码："+web_Data_out_list[0]);
			return;
		}    	
    	Util.println("webservice SM9验签成功！返回："+web_Data_out_list[0]);
    	paindata_global=data;
    	ciphdata_global=cipher_str;
    	long de_p=Pointer.nativeValue(cipher);//释放空间
    	Native.free(de_p);
    	Pointer.nativeValue(cipher, 0);
	}
	/**
	 * SM9数据验证签名
	 * 	      通过webservice接口进行签名，调用库接口进行验签，验签成功函数接口正确
	 * 
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void Verify(int datalen){

    	//调用动态库，进行签名计算
    	//定义入参
    	int idlen=id_global.length()/2;
    	int pubslen=pubs_global.length()/2;
    	String data=Util.GetRandom(datalen);	
    	String ds=ds_global;
		int dslen=ds.length()/2;
    	
		//webservice,进行签名		
    	String web_Data_out=WS.sm9_sign(pubs_global, Integer.toString(pubslen), ds, Integer.toString(dslen), data,Integer.toString(datalen));
    	String[] web_Data_out_list=web_Data_out.split("\\|");
    	//如果返回值数组第一个值不为1（成功），返回失败码，并退出
    	if (!web_Data_out_list[0].equals("1")) {
			Util.println("webservice SM9签名失败！错误码："+web_Data_out_list[0]);
			return;
		}
    	
    	Util.println("webservice SM9签名成功！返回签名值："+web_Data_out_list[1]);
    	String verifydata=web_Data_out_list[1];
    	int verifydatalen=verifydata.length()/2;
    	
    	//动态库验证webservice签名
    	Util.println("SM9数据验证签名,入参id："+id_global);
    	Util.println("SM9数据验证签名,入参idlen："+idlen);
    	Util.println("SM9数据验证签名,入参pubs_global："+pubs_global);
    	Util.println("SM9数据验证签名,入参pubs_globallen："+pubslen);
    	Util.println("SM9数据验证签名,入参data："+data);
    	Util.println("SM9数据验证签名,入参datalen："+datalen);
    	Util.println("SM9数据验证签名,入参verifydata："+verifydata);
    	Util.println("SM9数据验证签名,入参verifydatalen："+verifydatalen);
    	
    	byte[] id_b=Util.TwoHexStr2Byte(id_global);
    	byte[] pubs_b=Util.TwoHexStr2Byte(pubs_global);
    	byte[] data_b=Util.TwoHexStr2Byte(data);
    	byte[] verifydata_b=Util.TwoHexStr2Byte(verifydata);
    	
    	int outflag=CLibrary.SM9.sg_verify(id_b, idlen,pubs_b,pubslen,data_b, datalen,verifydata_b, verifydatalen);
    	if (outflag!=1) {
			Util.println("库文件SM9数据签名验证失败！错误码："+outflag);
			//return;
		}

    	Util.println("库文件SM9数据签名验证成功！返回："+outflag);
 
	}
}
