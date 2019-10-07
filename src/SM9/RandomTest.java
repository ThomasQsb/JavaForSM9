package SM9;
import com.webservice.*;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.*;
import javax.print.DocFlavor.STRING;

import com.sgcc.Util;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;
public class RandomTest {
	//===================================全局变量开始======================================
	private static String ks_global="";//全局变量  签名主私钥
	private static String pubs_global="";//全局变量  签名主公钥
	private static String ke_global="";//全局变量  加解密主私钥
	private static String pube_global="";//全局变量  加解密主公钥
	private static String ds_global="";//全局变量 用户签名私钥
	private static String de_global="";//全局变量 用户加解密私钥
	private static String de_a_global="";//全局变量 用户加解密私钥-密钥交换
	private static String de_ws_global="";//全局变量 用户加解密私钥加密机产生密钥交换时使用
	
	private static String id_global="";//全局变量 用户id
	private static String idR_global="";//全局变量 用户id
	private static String paindata_global="";//全局变量加密函数的 明文数据
	private static String paindata4_global="";//全局变量加密函数的 明文数据sm4
	private static String ciphdata_global="";//全局变量 解密函数的密文数据
	private static String ciphdata4_global="";//全局变量 解密函数的密文数据sm4
	private static String signpaindata_global="";//全局变量 签名函数的明文数据
	private static String signdata_global="";//全局变量 验签函数的密文数据
	private static String keydata_global="";//全局变量 key明文数据密钥交换
	
	private static String keypain_global="";//全局变量 key明文数据密钥封装
	private static String encapkey_global="";//全局变量 密钥封装函数的密文数据
	
	
	//===================================全局变量结束=======================================
	
	public static void test() {
		//生成加解密主密钥
		sg_genkey_e_lib();
		//生成签名主密钥
		sg_genkey_s_lib();
		//生成用户交换解密私钥
		id_global=Util.GetRandom((int)(Math.random()*2048+1));
		sg_userkeygen_e_lib(id_global, "3", ke_global);
		sg_userkeygen_e_lib(id_global, "2", ke_global);
		idR_global=Util.GetRandom((int)(Math.random()*2048+1));
		sg_userkeygen_e_ws(idR_global, "2", ke_global);
		//用户签名私钥
		sg_userkeygen_s_lib(id_global,  ks_global);
		//签名
		Sign((int)(Math.random()*1975+1));
		//验签
		Verify();
		//加密
		encrypt(0,(int)(Math.random()*1900+1));	
		encrypt(1,(int)(Math.random()*1900+1));	
		//解密
		Decrypt(0);
		Decrypt(1);
		//密钥封装
		encap((int)(Math.random()*2048+1));
		//密钥解封装
		Decap();
		//密钥交换发起方
	    agreenment_init((int)(Math.random()*2048+1));
		//密钥交换响应方
		agreenment_response((int)(Math.random()*2048+1));
		//随机测试
		for (int i = 1; i < 10000; i++) {
			
			int Rd=(int)(Math.random()*11+1);
			Util.println("=============SM9所有函数随机测试，随机测试次数为："+i);
			switch (Rd) {
			case 1:	//生成SM9用户签名私钥/解密私钥
				id_global=Util.GetRandom((int)(Math.random()*2048+1));
				sg_userkeygen_s_lib(id_global,  ks_global);
				sg_userkeygen_e_lib(id_global, "3", ke_global);
				encrypt(0,(int)(Math.random()*1900+1));		
				encrypt(1,(int)(Math.random()*1900+1));
				encap((int)(Math.random()*2048+1));
				Sign((int)(Math.random()*1985+1));
				sg_userkeygen_e_lib(id_global, "2", ke_global);
				idR_global=Util.GetRandom((int)(Math.random()*2048+1));
				sg_userkeygen_e_ws(idR_global, "2", ke_global);

			case 2:	//签名
				Sign((int)(Math.random()*1985+1));
			case 3:	//验签
				Verify();
			case 4:	//密钥封装
				encap((int)(Math.random()*2048+1));
			case 5:	//密钥解封装
				Decap();
			case 6:	//加密
				//KDF 模式加密解密
				encrypt(0,(int)(Math.random()*1900+1));				
			case 7:	//解密
				Decrypt(0);
			case 8:	//加密sm4	
				//sm4模式加密解密
				encrypt(1,(int)(Math.random()*1900+1));
			case 9:	//解密sm4
				Decrypt(1);
			case 10:	//密钥交换，发起方
				agreenment_init((int)(Math.random()*2048+1));
			case 11:	//密钥交换，响应方
				agreenment_response((int)(Math.random()*2048+1));

			}
		}
		
		
		
		
	}
	
	
	
	/**
	 * 内部接口--生成SM9加解密主密钥对--库版本
	 * 	 调用库产生SM9加解密主密钥对，便于其他接口使用
	 * 
	 * @param 无
	 *            
	 * @return 无
	 * 通过全局变量string类型 ke_global,pube_global返回结果
	 */
	private static void sg_genkey_e_lib() {
		Pointer pube=new Memory(10000);//开辟加解密公钥空间
		IntByReference pubelen=new IntByReference();//定义加解密公钥长度指针
		pubelen.setValue(128);//公钥长度赋初值128
		Pointer ke=new Memory(10000);//开辟加解密私钥空间
		IntByReference kelen=new IntByReference();//定义加解密私钥长度指针
		kelen.setValue(32);//私钥长度赋初值32
		
		int outflag=CLibrary.SM9.sg_genkey_e(pube, pubelen, ke, kelen);//调用库接口
    	if (outflag!=1) {
			Util.println("生成SM9加解密主密钥对失败！错误码："+outflag);
			return;
		}

    	ke_global=Util.byteToHex(ke.getByteArray(0, kelen.getValue()));//私钥出参由byte字节数组转化为16进制字符串
    	pube_global=Util.byteToHex(pube.getByteArray(0, pubelen.getValue()));//公钥出参由byte字节数组转化为16进制字符串
    	Util.println("生成SM9加解密主密钥对成功！加解密主公钥："+pube_global);
    	Util.println("生成SM9加解密主密钥对成功！加解密主私钥："+ke_global);
    	
    	long pube_p=Pointer.nativeValue(pube);//释放pointer空间
    	Native.free(pube_p);
    	Pointer.nativeValue(pube, 0);
    	
    	long ke_p=Pointer.nativeValue(ke);//释放pointer空间
    	Native.free(ke_p);
    	Pointer.nativeValue(ke, 0);
    	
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
	 * 内部接口--生成SM9用户加解密私钥--库版本
	 * 调用库产生SM9用户加解密私钥，便于其他接口使用
	 * @param id
	 * @param hid
	 * @param ke
	 * 
	 * @return 无  通过string型全局变量de_global返回用户加解密私钥
	 */	
	public static void sg_userkeygen_e_lib(String id,String hid,String ke) {

    	//调用动态库，生成SM9用户解密私钥
    	//定义入参
    	int idlen=id.length()/2;
    	byte hid_b=(byte)Integer.parseInt(hid);

    	int kelen=ke.length()/2;
    	
    	//定义出参
    	Pointer de=new Memory(10000);
    	IntByReference delen=new IntByReference();
    	delen.setValue(128);
    	
    	Util.println("生成SM9用户解密私钥,入参id："+id);
    	Util.println("生成SM9用户解密私钥,入参idlen："+idlen);
    	Util.println("生成SM9用户解密私钥,入参hid："+hid);
    	Util.println("生成SM9用户解密私钥,入参ke："+ke);
    	Util.println("生成SM9用户解密私钥,入参kelen："+kelen);
    	
    	byte[] id_b=Util.TwoHexStr2Byte(id);
    	byte[] ke_b=Util.TwoHexStr2Byte(ke);
    	
    	int outflag=CLibrary.SM9.sg_userkeygen_e(id_b, idlen, hid_b, ke_b, kelen, de, delen);
    	if (outflag!=1) {
			Util.println("库文件生成SM9用户解密私钥失败！错误码："+outflag);
			return;
		}
    	
    	String de_str=Util.byteToHex(de.getByteArray(0,delen.getValue()));
    	Util.println("库文件生成SM9用户解密私钥成功！解密私钥："+de_str);
    	
    	//与ws生产用户私钥比较
		String web_data_out=WS.sm9_userkeygen_e(id, Integer.toString(idlen), hid,ke, Integer.toString(kelen));
    	String[] web_data_out_list=web_data_out.split("\\|");
    	//如果返回值数组第一个值不为1（成功），返回失败码，并退出
    	if (!web_data_out_list[0].equals("1")) {
			Util.println("webservice SM9生成用户私钥失败！错误码："+web_data_out_list[0]);
			return;
		}
    	
    	Util.println("webservice SM9生成用户私钥成功！用户私钥："+web_data_out_list[1]);
    	if (!web_data_out_list[1].equals(de_str)) {
			Util.println("webservice生成SM9用户解密私钥与库文件生成的不一致！");
			return;
		}
    	Util.println("webservice生成SM9用户解密私钥与库文件生成的一致！");
    	if (hid.equals("2")){
    		de_a_global=de_str;
    	}
    	else {
    		de_global=de_str;
    	}
    	
    	
    	long de_p=Pointer.nativeValue(de);//释放空间
    	Native.free(de_p);
    	Pointer.nativeValue(de, 0);    	
	}
	/**
	 * 内部接口--生成SM9用户加解密私钥--加密机版本
	 * 调用库产生SM9用户加解密私钥，便于其他接口使用
	 * @param id
	 * @param hid
	 * @param ke
	 * 
	 * @return 无  通过string型全局变量de_global返回用户加解密私钥
	 */	
	public static void sg_userkeygen_e_ws(String id,String hid,String ke) {

    	//调用动态库，生成SM9用户解密私钥
    	//定义入参
    	int idlen=id.length()/2;
    	int kelen=ke.length()/2;
    	//webservice,生成SM9用户解密私钥
    	String web_userkeygen_out=WS.sm9_userkeygen_e(id, Integer.toString(idlen) ,hid, ke,Integer.toString(kelen));
    	String[] web_userkeygen_out_list=web_userkeygen_out.split("\\|");
    	//如果返回值数组第一个值不为1（成功），返回失败码，并退出
    	if (!web_userkeygen_out_list[0].equals("1")) {
			Util.println("webservice生成SM9用户解密私钥失败！错误码："+web_userkeygen_out_list[0]);
			return;
		}
    	
    	Util.println("webservice生成SM9用户解密私钥成功！解密私钥："+web_userkeygen_out_list[1]);
    	de_ws_global=web_userkeygen_out_list[1];	    	
	}
	public static void agreenment_init(int keylen) {	
		//生成加解密主密钥对
		//定义入参
    	int idlen=id_global.length()/2;
    	String pube=pube_global;
    	int pubelen=pube_global.length()/2;
    	String ke=ke_global;
    	int kelen=ke_global.length()/2;
    	int idRlen=idR_global.length()/2;
    	
    	String ws_ke=de_ws_global;
    	int wskelen=ws_ke.length()/2;
    	
    	//调用动态库，进行初始化
    	//定义出参
    	Pointer rtempS=new Memory(10000);
    	IntByReference rtempSlen=new IntByReference();
    	rtempSlen.setValue(10000);
    	
    	Pointer RtempP=new Memory(10000);
    	IntByReference RtempPlen=new IntByReference();
    	RtempPlen.setValue(10000);
    	
    	Util.println("SM9密钥交换初始化,入参idR："+idR_global);
    	Util.println("SM9密钥交换初始化,入参idRlen："+idRlen);
    	Util.println("SM9密钥交换初始化,入参pube："+pube_global);
    	Util.println("SM9密钥交换初始化,入参pubelen："+pubelen);

    	
    	byte[] idR_b=Util.TwoHexStr2Byte(idR_global);
    	byte[] pube_b=Util.TwoHexStr2Byte(pube_global);
    	
    	int outflag=CLibrary.SM9.sg_agreenment_init(idR_b, idRlen, pube_b, pubelen, rtempS, rtempSlen,RtempP, RtempPlen);
    	if (outflag!=1) {
			Util.println("库文件SM9密钥交换初始化失败！错误码："+outflag,"RED");
			return;
		}  	
    	String rtempS_str=Util.byteToHex(rtempS.getByteArray(0,rtempSlen.getValue()));
    	String RtempP_str=Util.byteToHex(RtempP.getByteArray(0,RtempPlen.getValue()));
    	Util.println("库文件SM9密钥交换成功！r临时私钥："+rtempS_str);
    	Util.println("库文件SM9密钥封装成功！R临时公钥："+RtempP_str);	
    	int RtempP_strlen=RtempP_str.length()/2;
    	int rtempS_strlen=rtempS_str.length()/2;
		//webservice,作为响应方第一次接受协商(UF)
    	String de=de_a_global;
		int delen=de.length()/2;
		
    	String web_data_out=WS.sm9_consult_response1(Integer.toString(keylen),"02",id_global, Integer.toString(idlen),idR_global, Integer.toString(idRlen),pube, Integer.toString(pubelen), ws_ke,Integer.toString(wskelen),RtempP_str,Integer.toString(RtempP_strlen));
    	String[] web_data_out_list=web_data_out.split("\\|");
    	//如果返回值数组第一个值不为1（成功），返回失败码，并退出
    	if (!web_data_out_list[0].equals("1")) {
			Util.println("webservice SM9第一次响应失败！错误码："+web_data_out_list[0],"RED");
			return;
		}
    	
    	Util.println("webservice SM9第一次响应成功！RB临时公钥数据："+web_data_out_list[1]);
    	Util.println("webservice SM9第一次响应成功！SB临时私钥数据："+web_data_out_list[3]);
    	Util.println("webservice SM9第一次响应成功！SB临时私钥长度："+web_data_out_list[3].length()/2);
    	Util.println("webservice SM9第一次响应成功！S2哈希数据："+web_data_out_list[5]);
    	Util.println("webservice SM9第一次响应成功！SKB密钥协商数据："+web_data_out_list[7]);
    	String RB=web_data_out_list[1];
    	int RBlen=RB.length()/2;
    	String SB=web_data_out_list[3];
    	int SBlen=SB.length()/2;
    	String S2=web_data_out_list[5];
    	int S2len=S2.length()/2;
    	String SKB=web_data_out_list[7];
    	int SKBlen=SKB.length()/2;
    	
    	
    	//调用动态库，进行密钥协商
    	//定义出参
    	Pointer SKA=new Memory(10000);
    	IntByReference SKAlen=new IntByReference();
    	SKAlen.setValue(SKBlen);
    	
    	Pointer S1=new Memory(10000);
    	IntByReference S1len=new IntByReference();
    	S1len.setValue(10000);
    	Pointer S2B=new Memory(10000);
    	IntByReference S2Blen=new IntByReference();
    	S2Blen.setValue(10000);
    
    	//随机插入其他函数
    	switch ((int)(Math.random()*10+1)) {
    	case 1:  //签名
    		Sign((int)(Math.random()*1975+1));
    	case 2:  //验签
    		Verify();
    	case 3:  //加密
    		encrypt(0,(int)(Math.random()*1900+1));
    	case 4:  //加密sm4
    		encrypt(1,(int)(Math.random()*1900+1));	
    	case 5:  //解密
    		Decrypt(0);
    	case 6:  //解密sm4
    		Decrypt(1);
    	case 7:  //封装
    		encap((int)(Math.random()*2048+1));
    	case 8:  //解封装
    		Decap();
    	}

    	//定义入参
    	int role=0; //0发起方；1响应方

    	Util.println("SM9密钥交换,入参pube："+pube_global);
    	Util.println("SM9密钥交换,入参pubelen："+pubelen);
    	Util.println("SM9密钥交换,入参role："+role);
    	Util.println("SM9密钥交换,入参id："+id_global);
    	Util.println("SM9密钥交换,入参idlen："+idlen);
    	Util.println("SM9密钥交换,入参用户私钥de："+de);
    	Util.println("SM9密钥交换,入参delen："+delen);
    	Util.println("SM9密钥交换,入参随机数r临时私钥rtempS："+rtempS_str);
    	Util.println("SM9密钥交换,入参rtempS_strlen："+rtempS_strlen);
    	Util.println("SM9密钥交换,入参随机数R临时公钥RtempP："+RtempP_str);
    	Util.println("SM9密钥交换,入参RtempP_strlen："+RtempP_strlen);
    	Util.println("SM9密钥交换,入参对方idR："+idR_global);
    	Util.println("SM9密钥交换,入参对方idRlen："+idRlen);
    	Util.println("SM9密钥交换,入参对方临时公钥RB："+RB);
    	Util.println("SM9密钥交换,入参对方RBlen："+RBlen);
    	
    	
    	byte[] id_b=Util.TwoHexStr2Byte(id_global);
    	byte[] de_b=Util.TwoHexStr2Byte(de);
    	byte[] rtempS_b=Util.TwoHexStr2Byte(rtempS_str);
    	byte[] RtempP_b=Util.TwoHexStr2Byte(RtempP_str);
    	byte[] RB_b=Util.TwoHexStr2Byte(RB);

    	
    	int outflag1=CLibrary.SM9.sg_agreenment(pube_b, pubelen, role,id_b, idlen, de_b,delen,rtempS_b, rtempS_strlen,RtempP_b, RtempP_strlen,idR_b, idRlen,RB_b,RBlen,SKA,SKAlen,S1,S1len,S2B,S2Blen);
    	if (outflag1!=1) {
			Util.println("库文件SM9密钥交换失败！错误码："+outflag1,"RED");
			return;
		}  	
    	String SKA_str=Util.byteToHex(SKA.getByteArray(0,SKAlen.getValue()));
    	String S1_str=Util.byteToHex(S1.getByteArray(0,S1len.getValue()));
    	String S2B_str=Util.byteToHex(S2B.getByteArray(0,S2Blen.getValue()));
    	Util.println("库文件SM9密钥交换成功！协商密钥SK："+SKA_str);
    	Util.println("库文件SM9密钥交换成功！协商哈希值A："+S1_str);
    	Util.println("库文件SM9密钥封装成功！协商哈希值B："+S2B_str);	
    	//webservice,作为响应方第二次接受协商(UH)
		int S1_strlen=S1_str.length()/2;
    	String web_data_out1=WS.sm9_consult_response2(S2,Integer.toString(S2len),S1_str, Integer.toString(S1_strlen));
    	String[] web_data_out_list1=web_data_out1.split("\\|");
    	//如果返回值数组第一个值不为1（成功），返回失败码，并退出
    	if (!web_data_out_list1[0].equals("1")) {
			Util.println("webservice SM9第二次响应失败！错误码："+web_data_out_list1[0],"RED");
			System.out.println("密钥交换失败");
			return;
		}
    	//比较生成的keylen与申请的一致
    	if (SKA_str.length()/2!=keylen) {
			Util.println("失败协商密钥长度不正确！","RED");
			System.err.println("密钥交换失败");
			return;
		}
    	Util.println("协商密钥长度正确！");
 	   //比较协商密钥和sk是否一致
	    	if (!SKA_str.equals(SKB)) {
				Util.println("失败发起方协商密钥与响应方协商密钥不一致！","RED");
				System.err.println("密钥交换失败");
				return;
			}
	
    	Util.println("webservice SM9第二次响应成功！密钥交换流程结束");
    	
    	
    	long de_p=Pointer.nativeValue(rtempS);//释放空间
    	Native.free(de_p);
    	Pointer.nativeValue(rtempS, 0);
    	long de_p1=Pointer.nativeValue(RtempP);//释放空间
    	Native.free(de_p1);
    	Pointer.nativeValue(RtempP, 0);
    	long de_p2=Pointer.nativeValue(S1);//释放空间
    	Native.free(de_p2);
    	Pointer.nativeValue(S1, 0);
    	long de_p3=Pointer.nativeValue(SKA);//释放空间
    	Native.free(de_p3);
    	Pointer.nativeValue(SKA, 0);
    	long de_p4=Pointer.nativeValue(S2B);//释放空间
    	Native.free(de_p4);
    	Pointer.nativeValue(S2B, 0);
	}
	/**
	 * SM9密钥交换响应方
	 * 	     ws作为发起方，动态库作为响应方，对比协商密钥是否一致
	 * 
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void agreenment_response(int keylen) {	

    	//定义入参
    	int idlen=id_global.length()/2;
    	String pube=pube_global;
    	int pubelen=pube_global.length()/2;
    	String ke=ke_global;
    	int kelen=ke_global.length()/2;
    	int idRlen=idR_global.length()/2;
    	String de=de_a_global;
		int delen=de.length()/2;
    	
    	String ws_ke=de_ws_global;
    	int wskelen=ws_ke.length()/2;		
		//ws作为发起方，第一次发起协商，UE
    	String web_data_out=WS.sm9_consult_request1(id_global, Integer.toString(idlen),pube, Integer.toString(pubelen),"2");
    	String[] web_data_out_list=web_data_out.split("\\|");
    	//如果返回值数组第一个值不为1（成功），返回失败码，并退出
    	if (!web_data_out_list[0].equals("1")) {
			Util.println("webservice SM9第一次发起协商失败！错误码："+web_data_out_list[0]);
			return;
		}   	
    	Util.println("webservice SM9第一次发起协商成功！RA临时公钥数据："+web_data_out_list[1]);
    	Util.println("webservice SM9第一次发起协商成功！SA临时私钥数据："+web_data_out_list[3]);
    	String RA=web_data_out_list[1];
    	int RAlen=RA.length()/2;
    	String SA=web_data_out_list[3];
    	int SAlen=SA.length()/2;
    	//动态库作为响应方进行初始化
    	//定义出参
    	Pointer rtempS=new Memory(10000);
    	IntByReference rtempSlen=new IntByReference();
    	rtempSlen.setValue(10000);
    	
    	Pointer RtempP=new Memory(10000);
    	IntByReference RtempPlen=new IntByReference();
    	RtempPlen.setValue(10000);
    	
    	Util.println("SM9密钥交换初始化,入参idR："+idR_global);
    	Util.println("SM9密钥交换初始化,入参idRlen："+idRlen);
    	Util.println("SM9密钥交换初始化,入参pube："+pube_global);
    	Util.println("SM9密钥交换初始化,入参pubelen："+pubelen);
   	
    	byte[] idR_b=Util.TwoHexStr2Byte(idR_global);
    	byte[] pube_b=Util.TwoHexStr2Byte(pube_global);
    	
    	int outflag=CLibrary.SM9.sg_agreenment_init(idR_b, idRlen, pube_b, pubelen, rtempS, rtempSlen,RtempP, RtempPlen);
    	if (outflag!=1) {
			Util.println("库文件SM9密钥交换初始化失败！错误码："+outflag);
			return;
		}  	
    	String rtempS_str=Util.byteToHex(rtempS.getByteArray(0,rtempSlen.getValue()));
    	String RtempP_str=Util.byteToHex(RtempP.getByteArray(0,RtempPlen.getValue()));
    	Util.println("库文件SM9密钥交换成功！r临时私钥："+rtempS_str);
    	Util.println("库文件SM9密钥封装成功！R临时公钥："+RtempP_str);	
    	int RtempP_strlen=RtempP_str.length()/2;
    	int rtempS_strlen=rtempS_str.length()/2;

    	//随机插入其他函数
    	switch ((int)(Math.random()*10+1)) {
    	case 1:  //签名
    		Sign((int)(Math.random()*1975+1));
    	case 2:  //验签
    		Verify();
    	case 3:  //加密
    		encrypt(0,(int)(Math.random()*1900+1));
    	case 4:  //加密sm4
    		encrypt(1,(int)(Math.random()*1900+1));	
    	case 5:  //解密
    		Decrypt(0);
    	case 6:  //解密sm4
    		Decrypt(1);
    	case 7:  //封装
    		encap((int)(Math.random()*2048+1));
    	case 8:  //解封装
    		Decap();
    	}
    	//动态库响应方，返回验证数据
    	//定义入参
    	int role=1; //0发起方；1响应方
    	Util.println("SM9密钥交换,入参pube："+pube_global);
    	Util.println("SM9密钥交换,入参pubelen："+pubelen);
    	Util.println("SM9密钥交换,入参role："+role);
    	Util.println("SM9密钥交换,入参id："+id_global);
    	Util.println("SM9密钥交换,入参idlen："+idlen);
    	Util.println("SM9密钥交换,入参用户私钥de："+de);
    	Util.println("SM9密钥交换,入参delen："+delen);
    	Util.println("SM9密钥交换,入参随机数r临时私钥rtempS："+rtempS_str);
    	Util.println("SM9密钥交换,入参rtempS_strlen："+rtempS_strlen);
    	Util.println("SM9密钥交换,入参随机数R临时公钥RtempP："+RtempP_str);
    	Util.println("SM9密钥交换,入参RtempP_strlen："+RtempP_strlen);
    	Util.println("SM9密钥交换,入参对方idR："+idR_global);
    	Util.println("SM9密钥交换,入参对方idRlen："+idRlen);
    	Util.println("SM9密钥交换,入参对方临时公钥RA："+RA);
    	Util.println("SM9密钥交换,入参对方RAlen："+RAlen);
    	//定义出参
    	Pointer SKB=new Memory(10000);
    	IntByReference SKBlen=new IntByReference();
    	SKBlen.setValue(keylen);
    	
    	Pointer S2=new Memory(10000);
    	IntByReference S2len=new IntByReference();
    	S2len.setValue(10000);
    	Pointer S1B=new Memory(10000);
    	IntByReference S1Blen=new IntByReference();
    	S1Blen.setValue(10000);
    	
    	byte[] id_b=Util.TwoHexStr2Byte(id_global);
    	byte[] de_b=Util.TwoHexStr2Byte(de);
    	byte[] rtempS_b=Util.TwoHexStr2Byte(rtempS_str);
    	byte[] RtempP_b=Util.TwoHexStr2Byte(RtempP_str);
    	byte[] RA_b=Util.TwoHexStr2Byte(RA);
    	
    	int outflag1=CLibrary.SM9.sg_agreenment(pube_b, pubelen, role,id_b, idlen, de_b,delen,rtempS_b, rtempS_strlen,RtempP_b, RtempP_strlen,idR_b, idRlen,RA_b,RAlen,SKB,SKBlen,S2,S2len,S1B,S1Blen);
    	if (outflag1!=1) {
			Util.println("库文件SM9密钥交换失败！错误码："+outflag1);
			return;
		}  	
    	String SKB_str=Util.byteToHex(SKB.getByteArray(0,SKBlen.getValue()));
    	String S2_str=Util.byteToHex(S2.getByteArray(0,S2len.getValue()));
    	int S2_strlen=S2_str.length()/2;
    	String S1B_str=Util.byteToHex(S1B.getByteArray(0,S1Blen.getValue()));
    	Util.println("库文件SM9密钥交换成功！协商密钥SKB："+SKB_str);
    	Util.println("库文件SM9密钥交换成功！协商哈希值B："+S2_str);
    	Util.println("库文件SM9密钥封装成功！协商哈希值A："+S1B_str);	
    	
    	
    	
    	//ws作为发起方，第二次发起密钥交换UG
    	Util.println("SM9第二次发起密钥交换UG,入参keylen："+keylen);
    	Util.println("SM9第二次发起密钥交换UG,入参idR："+idR_global);
    	Util.println("SM9第二次发起密钥交换UG,入参idRlen："+idRlen);
    	Util.println("SM9第二次发起密钥交换UG,入参id："+id_global);
    	Util.println("SM9第二次发起密钥交换UG,入参idlen："+idlen);
    	Util.println("SM9第二次发起密钥交换UG,入参pube："+pube);
    	Util.println("SM9第二次发起密钥交换UG,入参pubelen："+pubelen);
    	Util.println("SM9第二次发起密钥交换UG,入参ws_ke："+ws_ke);
    	Util.println("SM9第二次发起密钥交换UG,入参wskelen："+wskelen);
    	Util.println("SM9第二次发起密钥交换UG,入参RtempP_str："+RtempP_str);
    	Util.println("SM9第二次发起密钥交换UG,入参RtempP_strlen："+RtempP_strlen);
    	Util.println("SM9第二次发起密钥交换UG,入参rtempS_str："+S2_str);
    	Util.println("SM9第二次发起密钥交换UG,入参rtempS_strlen："+S2_strlen);
    	Util.println("SM9第二次发起密钥交换UG,入参RA："+RA);
    	Util.println("SM9第二次发起密钥交换UG,入参RAlen："+RAlen);
    	Util.println("SM9第二次发起密钥交换UG,入参SA："+SA);
    	Util.println("SM9第二次发起密钥交换UG,入参SAlen："+SAlen);
    	
    	String web_data_out11=WS.sm9_consult_request2(Integer.toString(keylen),idR_global, Integer.toString(idRlen),id_global, Integer.toString(idlen),pube, Integer.toString(pubelen),ws_ke,Integer.toString(wskelen),RtempP_str,Integer.toString(RtempP_strlen),S2_str,Integer.toString(S2_strlen),RA,Integer.toString(RAlen),SA,Integer.toString(SAlen));
    	String[] web_data_out_list11=web_data_out11.split("\\|");
    	//如果返回值数组第一个值不为1（成功），返回失败码，并退出
    	if (!web_data_out_list11[0].equals("1")) {
			Util.println("webservice SM9第二次发起协商失败！错误码："+web_data_out_list11[0]);
			return;
		}   	
    	Util.println("webservice SM9第二次发起协商成功！S1哈希数据："+web_data_out_list11[1]);
    	Util.println("webservice SM9第二次发起协商成功！KEYA协商密钥数据："+web_data_out_list11[3]);
    	String S1=web_data_out_list11[1];
    	int S1len=S1.length()/2;
    	String KEYA=web_data_out_list11[3];
    	int KEYAlen=KEYA.length()/2;
    	//比较生成的keylen与申请的一致
    	if (KEYAlen!=keylen) {
			Util.println("失败协商密钥长度不正确！","RED");
			System.out.println("密钥交换失败");
			return;
		}
    	Util.println("协商密钥长度正确！");
    	
    	//比较哈希值和sk是否一致
    	if (!SKB_str.equals(KEYA)) {
			Util.println("失败发起方协商密钥与响应方协商密钥不一致！","RED");
			System.err.println("密钥交换失败");
			return;
		}
    	Util.println("发起方协商密钥与响应方协商密钥一致！");
    	if (!S1B_str.equals(S1)) {
			Util.println("发起方计算哈希值与响应方计算哈希值不一致！","RED");
			System.out.println("密钥交换失败");
			return;
		}
    	Util.println("发起方计算哈希值与响应方计算哈希值一致！");
    	
    	long de_p=Pointer.nativeValue(rtempS);//释放空间
    	Native.free(de_p);
    	Pointer.nativeValue(rtempS, 0);
    	long de_p1=Pointer.nativeValue(RtempP);//释放空间
    	Native.free(de_p1);
    	Pointer.nativeValue(RtempP, 0);
    	long de_p2=Pointer.nativeValue(S2);//释放空间
    	Native.free(de_p2);
    	Pointer.nativeValue(S2, 0);
    	long de_p3=Pointer.nativeValue(SKB);//释放空间
    	Native.free(de_p3);
    	Pointer.nativeValue(SKB, 0);
    	long de_p4=Pointer.nativeValue(S1B);//释放空间
    	Native.free(de_p4);
    	Pointer.nativeValue(S1B, 0);
    	
    	Util.println("动态库作为响应方密钥协商成功！");			
			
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
			Util.println("webservice SM9验签失败！错误码："+web_Data_out_list[0],"RED");
			System.out.println("ws验证签名失败！");
			return;
		}    	
    	Util.println("webservice SM9验签成功！返回："+web_Data_out_list[0]);
    	signpaindata_global=data;
    	signdata_global=cipher_str;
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
	public static void Verify(){

    	//调用动态库，进行签名计算
    	//定义入参
    	int idlen=id_global.length()/2;
    	int pubslen=pubs_global.length()/2;
    	String data=signpaindata_global;	
    	String ds=ds_global;
		int dslen=ds.length()/2;
    	int datalen=data.length()/2;
    	
    	String verifydata=signdata_global;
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
			Util.println("库文件SM9数据签名验证失败！错误码："+outflag,"RED");
			System.out.println("DLL验证签名失败！");
			return;
		}

    	Util.println("库文件SM9数据签名验证成功！返回："+outflag);
	}
	/**
	 * SM9数据加密
	 * 	      调用库接口进行加密，通过webservice接口进行解密，对比解密后明文是否正确
	 * mode 0KDF,1sm4
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void encrypt(int mode,int ilen) {

    	int idlen=id_global.length()/2;
    	int pubelen=pube_global.length()/2;
    	String data=Util.GetRandom(ilen);
    	int datalen=data.length()/2;
    	int enmode=mode;
    			    	
    	//定义出参
    	Pointer cipher=new Memory(10000);
    	IntByReference cipherlen=new IntByReference();
    	cipherlen.setValue(10000);
    	
    	Util.println("SM9数据加密,入参id："+id_global);
    	Util.println("SM9数据加密,入参idlen："+idlen);
    	Util.println("SM9数据加密,入参pube："+pube_global);
    	Util.println("SM9数据加密,入参pubelen："+pubelen);
    	Util.println("SM9数据加密,入参data："+data);
    	Util.println("SM9数据加密,入参datalen："+datalen);
    	Util.println("SM9数据加密,入参enmode："+enmode);
    	
    	byte[] id_b=Util.TwoHexStr2Byte(id_global);
    	byte[] pube_b=Util.TwoHexStr2Byte(pube_global);
    	byte[] data_b=Util.TwoHexStr2Byte(data);
    	
    	int outflag=CLibrary.SM9.sg_encrypt(id_b, idlen, pube_b, pubelen, data_b, datalen,enmode,cipher, cipherlen);
    	if (outflag!=1) {
			Util.println("库文件SM9数据加密失败！错误码："+outflag);
			return;
		}
    	
    	String cipher_str=Util.byteToHex(cipher.getByteArray(0,cipherlen.getValue()));
    	Util.println("库文件SM9数据加密成功！密文："+cipher_str);
    	String temp=cipher_str;
    	int templen=temp.length()/2;
    	Util.println("库文件SM9数据加密成功！密文长度："+templen);
		String de=de_global;
		int delen=de.length()/2;			
		//webservice,进行解密		
    	String web_userkeygen_out=WS.sm9_decrypt(id_global, Integer.toString(idlen), de, Integer.toString(delen), cipher_str, Integer.toString(cipherlen.getValue()),Integer.toString(enmode));
    	String[] web_userkeygen_out_list=web_userkeygen_out.split("\\|");
    	//如果返回值数组第一个值不为1（成功），返回失败码，并退出
    	if (!web_userkeygen_out_list[0].equals("1")) {
			Util.println("webservice SM9解密失败！错误码："+web_userkeygen_out_list[0]);
			return;
		}
    	
    	Util.println("webservice SM9解密成功！明文："+web_userkeygen_out_list[1]);
    	
    	//比较webservice解密得到的明文与库加密的明文
    	if (!web_userkeygen_out_list[1].equals(data)) {
			Util.println("webservice解密得到的明文与库加密的明文不一致！");
			System.out.println("ws解密失败！");
			return;
		}
    	Util.println("webservice解密得到的明文与库加密的明文一致！");
    	if(mode==0) {
    	paindata_global=data;
    	ciphdata_global=cipher_str;
    	}
    	else {
    		paindata4_global=data;
        	ciphdata4_global=cipher_str;
    	}    	
    	long de_p=Pointer.nativeValue(cipher);//释放空间
    	Native.free(de_p);
    	Pointer.nativeValue(cipher, 0);    	
	}
	/**
	 * SM9数据解密
	 * 	      通过webservice接口进行加密，调用动态库进行解密，对比明文是否一致
	 * mode 0KDF,1sm4,ilen传入明文数据长度
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void Decrypt(int mode) {
    	//调用动态库，进行加密计算
    	//定义入参
    	int idlen=id_global.length()/2;
    	String pube=pube_global;
    	int pubelen=pube_global.length()/2;
    	String data;
    	String cipherdata;
    	if(mode==0) {
    		data=paindata_global;
    		cipherdata=ciphdata_global;
    	}
    	else {
    		data=paindata4_global;
    		cipherdata=ciphdata4_global;
    	}

    	int datalen=data.length()/2;
    	int enmode=mode;
    	int hid=3;
    	String de=de_global;
		int delen=de.length()/2;
    	//定义出参
    	Pointer cipher=new Memory(10000);
    	IntByReference cipherlen=new IntByReference();
    	cipherlen.setValue(10000);
    	
    	Util.println("SM9数据解密,入参id："+id_global);
    	Util.println("SM9数据解密,入参idlen："+idlen);
    	Util.println("SM9数据解密,入参de："+de_global);
    	Util.println("SM9数据解密,入参delen："+delen);
    	Util.println("SM9数据解密,入参data："+cipherdata);
    	Util.println("SM9数据解密,入参datalen："+datalen);
    	Util.println("SM9数据解密,入参enmode："+enmode);
    	
    	byte[] id_b=Util.TwoHexStr2Byte(id_global);
    	byte[] de_b=Util.TwoHexStr2Byte(de);
    	byte[] cipherdata_b=Util.TwoHexStr2Byte(cipherdata);
    	int cipherdatalen=cipherdata.length()/2;
    	
    	int outflag=CLibrary.SM9.sg_decrypt(id_b,idlen,de_b, delen, cipherdata_b, cipherdatalen,enmode,cipher,cipherlen);
    	if (outflag!=1) {
			Util.println("库文件SM9数据解密失败！错误码："+outflag);
			return;
		}
    	
    	String cipher_str=Util.byteToHex(cipher.getByteArray(0,cipherlen.getValue()));
    	Util.println("库文件SM9数据解密成功！解密后的明文为："+cipher_str);   		
    	//比较动态库解密得到的明文与原明文一致
    	if (!cipher_str.equals(data)) {
			Util.println("动态库解密得到的明文与原明文不一致！","RED");
			System.out.println("解密验证明文失败！");
			return;
		}
    	Util.println("动态库解密得到的明文与原明文一致！");
    	
    	long de_p=Pointer.nativeValue(cipher);//释放空间
    	Native.free(de_p);
    	Pointer.nativeValue(cipher, 0);

	}
	/**
	 * SM9密钥封装
	 * 	      调用库接口进行密钥封装，通过webservice接口进行密钥解封，对比解密后明文是否正确
	 * 
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void encap(int keylen) {

		
    	//调用动态库，进行加密封装
    	//定义入参
    	int idlen=id_global.length()/2;
    	int pubelen=pube_global.length()/2;
    			    	
    	//定义出参
    	Pointer cipher=new Memory(10000);
    	IntByReference cipherlen=new IntByReference();
    	cipherlen.setValue(10000);
    	
    	Pointer keydata=new Memory(10000);
    	IntByReference keydatalen=new IntByReference();
    	keydatalen.setValue(keylen);
    	
    	Util.println("SM9密钥封装,入参id："+id_global);
    	Util.println("SM9密钥封装,入参idlen："+idlen);
    	Util.println("SM9密钥封装,入参pube："+pube_global);
    	Util.println("SM9密钥封装,入参pubelen："+pubelen);

    	
    	byte[] id_b=Util.TwoHexStr2Byte(id_global);
    	byte[] pube_b=Util.TwoHexStr2Byte(pube_global);
    	
    	int outflag=CLibrary.SM9.sg_encap(id_b, idlen, pube_b, pubelen, keydata, keydatalen,cipher, cipherlen);
    	if (outflag!=1) {
			Util.println("库文件SM9密钥封装失败！错误码："+outflag);
			return;
		}  	
    	String cipher_str=Util.byteToHex(cipher.getByteArray(0,cipherlen.getValue()));
    	String keydata_str=Util.byteToHex(keydata.getByteArray(0,keydatalen.getValue()));
    	Util.println("库文件SM9密钥封装成功！key明文："+keydata_str);
    	Util.println("库文件SM9密钥封装成功！key密文："+cipher_str);
    	
		String de=de_global;
		int delen=de.length()/2;
    	//webservice,进行解封装
    	String web_data_out=WS.sm9_decap(id_global, Integer.toString(idlen), de, Integer.toString(delen), cipher_str, Integer.toString(cipherlen.getValue()),Integer.toString(keydatalen.getValue()));
    	String[] web_data_out_list=web_data_out.split("\\|");
    	//如果返回值数组第一个值不为1（成功），返回失败码，并退出
    	if (!web_data_out_list[0].equals("1")) {
			Util.println("webservice SM9解封装失败！错误码："+web_data_out_list[0]);
			return;
		}
    	
    	Util.println("webservice SM9解封装成功！key明文："+web_data_out_list[1]);
    	
    	//比较webservice解密得到的明文与库加密的明文
    	if (!web_data_out_list[1].equals(keydata_str)) {
			Util.println("webservice解密得到的明文与库加密的明文不一致！");
			System.out.println("ws解封装失败！");
			return;
		}
    	Util.println("webservice解密得到的明文与库加密的明文一致！");
    	
    	encapkey_global=cipher_str;
    	keypain_global=keydata_str;
    	
    	long de_p=Pointer.nativeValue(cipher);//释放空间
    	Native.free(de_p);
    	Pointer.nativeValue(cipher, 0);
    	long de_m=Pointer.nativeValue(keydata);//释放空间
    	Native.free(de_m);
    	Pointer.nativeValue(keydata, 0);    	
	}
	/**
	 * SM9数据解封装
	 * 	      通过webservice接口进行封装，调用动态库进行解封装，对比明文是否一致
	 * 
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void Decap() {
		
    	//调用动态库，进行加密计算
    	//定义入参
    	int idlen=id_global.length()/2;
    	String pube=pube_global;
    	int pubelen=pube_global.length()/2;
    	int enmode=3;
    	
    	//webservice,进行加密
    	String de=de_global;
		int delen=de.length()/2;
		String keydata=keypain_global;
    	int keydatalen=keydata.length()/2;
    	String keydatacipher=encapkey_global;
    	int keydatacipherlen=keydatacipher.length()/2;
    	//定义出参
    	Pointer cipher=new Memory(10000);
    	IntByReference cipherlen=new IntByReference();
    	cipherlen.setValue(keydatalen);
    	
    	Util.println("SM9数据解封装,入参id："+id_global);
    	Util.println("SM9数据解封装,入参idlen："+idlen);
    	Util.println("SM9数据解封装,入参de："+de_global);
    	Util.println("SM9数据解封装,入参delen："+delen);
    	Util.println("SM9数据解封装,入参keydatacipher："+keydatacipher);
    	Util.println("SM9数据解封装,入参keydatacipherlen："+keydatacipherlen);
    	
    	byte[] id_b=Util.TwoHexStr2Byte(id_global);
    	byte[] de_b=Util.TwoHexStr2Byte(de);
    	byte[] cipherdata_b=Util.TwoHexStr2Byte(keydatacipher);
    	
    	int outflag=CLibrary.SM9.sg_decap(id_b,idlen,de_b, delen, cipherdata_b, keydatacipherlen,cipher,cipherlen);
    	if (outflag!=1) {
			Util.println("库文件SM9数据解封装失败！错误码："+outflag);
			return;
		}
    	
    	String cipher_str=Util.byteToHex(cipher.getByteArray(0,cipherlen.getValue()));
    	int cipher_strlen=cipher_str.length()/2;
    	Util.println("库文件SM9数据解封装成功！解密后的明文为："+cipher_str);   	
    	Util.println("库文件SM9数据解封装成功！解密后的明文长度为："+cipher_strlen); 
    	//比较动态库解密得到的明文与原明文一致
    	if (!cipher_str.equals(keydata)) {
			Util.println("动态库解密得到的明文与原明文不一致！");
			System.out.println("dll解封装失败！");
			return;
		}
    	Util.println("动态库解密得到的明文与原明文一致！");
    	
    	long de_p=Pointer.nativeValue(cipher);//释放空间
    	Native.free(de_p);
    	Pointer.nativeValue(cipher, 0);
	}
}
