package SM9;
import com.webservice.*;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;

import javax.print.DocFlavor.STRING;

import com.sgcc.Util;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;

public class encapANDdecap {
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
	private static String keydata_global="";//全局变量 key明文数据
	//===================================全局变量结束=======================================
	/**
	 * 交互测试交互界面函数
	 * 
	 * @param 无
	 *            
	 * @return int 0（继续）、1（退出）
	 */
	public static void test() {
		//生成加解密主密钥
		sg_genkey_e_lib();
		//生成用户解密私钥
		id_global=Util.GetRandom(8);
		sg_userkeygen_e_lib(id_global, "3", ke_global);
		//密钥封装解封装异常流程测试开始---------
		encap(15);
		//1、密钥解封装函数keylen小于实际明文keylen 长度
		//定义出参
    	Pointer cipher=new Memory(10000);
    	IntByReference cipherlen=new IntByReference();
    	cipherlen.setValue(14);
    	//
    	int idlen=id_global.length()/2;
    	int delen=de_global.length()/2;
    	int keydatacipherlen=ciphdata_global.length()/2;
    	Util.println("SM9数据解封装,入参id："+id_global);
    	Util.println("SM9数据解封装,入参idlen："+idlen);
    	Util.println("SM9数据解封装,入参de："+de_global);
    	Util.println("SM9数据解封装,入参delen："+delen);
    	Util.println("SM9数据解封装,入参keydatacipher："+ciphdata_global);
    	Util.println("SM9数据解封装,入参keydatacipherlen："+keydatacipherlen);
    	
    	byte[] id_b=Util.TwoHexStr2Byte(id_global);
    	byte[] de_b=Util.TwoHexStr2Byte(de_global);
    	byte[] cipherdata_b=Util.TwoHexStr2Byte(ciphdata_global);
    	int cipherdatalen=ciphdata_global.length()/2;
    	
    	int outflag=CLibrary.SM9.sg_decap(id_b,idlen,de_b, delen, cipherdata_b, cipherdatalen,cipher,cipherlen);
    	if (outflag!=1) {
			Util.println("1库文件SM9数据解封装keylen小于实际长度失败！错误码："+outflag);
			return;
		}
    	String cipher_str=Util.byteToHex(cipher.getByteArray(0,cipherlen.getValue()));
    	int cipher_strlen=cipher_str.length()/2;
    	Util.println("库文件SM9数据解封装成功！解密后的明文为："+cipher_str);
    	Util.println("库文件SM9数据封装成功！-------------原明文为："+keydata_global);
    	Util.println("库文件SM9数据解封装成功！解密后的明文长度为："+cipher_strlen); 

		//2、密钥解封装函数keylen大于实际明文keylen 长度
    	cipherlen.setValue(16);
    	int outflag1=CLibrary.SM9.sg_decap(id_b,idlen,de_b, delen, cipherdata_b, cipherdatalen,cipher,cipherlen);
    	if (outflag1!=1) {
			Util.println("2库文件SM9数据解封装keylen大于实际长度失败！错误码："+outflag1);
			return;
		}
    	cipher_str=Util.byteToHex(cipher.getByteArray(0,cipherlen.getValue()));
    	cipher_strlen=cipher_str.length()/2;
    	Util.println("库文件SM9数据解封装成功！解密后的明文为："+cipher_str);
    	Util.println("库文件SM9数据封装成功！-------------原明文为："+keydata_global);
    	Util.println("库文件SM9数据解封装成功！解密后的明文长度为："+cipher_strlen); 
    	//3、密钥解封装函数解密密文错误
    	cipherlen.setValue(15);
    	cipherdata_b=Util.TwoHexStr2Byte(Util.GetRandom(64));
    	int outflag11=CLibrary.SM9.sg_decap(id_b,idlen,de_b, delen, cipherdata_b, cipherdatalen,cipher,cipherlen);
    	if (outflag11!=0) {
			Util.println("3库文件SM9数据解封装密文错误，解封装失败！错误码："+outflag11);
			return;
		}
    	
		//密钥封装解封装异常流程测试结束---------
		//生成id随机数
		for (int i = 1; i < 2048; i++) {
			
			Util.println("=============SM9密钥封装解封装函数数据遍历测试，测试数据长度为："+i);
			id_global=Util.GetRandom(i);
			//根据用户id生成用户解密私钥
			sg_userkeygen_e_lib(id_global, "3", ke_global);
			//密钥封装
			encap(i);
			//解封装
			Decap(i);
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
    	
    	de_global=de_str;
    	
    	long de_p=Pointer.nativeValue(de);//释放空间
    	Native.free(de_p);
    	Pointer.nativeValue(de, 0);
    	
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
			return;
		}
    	Util.println("webservice解密得到的明文与库加密的明文一致！");
    	
    	ciphdata_global=cipher_str;
    	keydata_global=keydata_str;
    	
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
	public static void Decap(int keylen) {
		
    	//调用动态库，进行加密计算
    	//定义入参
    	int idlen=id_global.length()/2;
    	String pube=pube_global;
    	int pubelen=pube_global.length()/2;
    	int enmode=3;
    	
    	//webservice,进行加密
    	String de=de_global;
		int delen=de.length()/2;
		
    	String web_data_out=WS.sm9_encap(id_global, Integer.toString(idlen), pube, Integer.toString(pubelen), Integer.toString(enmode),Integer.toString(keylen));
    	String[] web_data_out_list=web_data_out.split("\\|");
    	//如果返回值数组第一个值不为1（成功），返回失败码，并退出
    	if (!web_data_out_list[0].equals("1")) {
			Util.println("webservice SM9密钥封装失败！错误码："+web_data_out_list[0]);
			return;
		}
    	
    	Util.println("webservice SM9封装成功！密钥明文数据："+web_data_out_list[1]);
    	Util.println("webservice SM9封装成功！密钥密文数据："+web_data_out_list[3]);
    	String keydata=web_data_out_list[1];
    	int keydatalen=keydata.length()/2;
    	String keydatacipher=web_data_out_list[3];
    	int keydatacipherlen=keydatacipher.length()/2;
    	//定义出参
    	Pointer cipher=new Memory(10000);
    	IntByReference cipherlen=new IntByReference();
    	cipherlen.setValue(keylen);
    	
    	Util.println("SM9数据解封装,入参id："+id_global);
    	Util.println("SM9数据解封装,入参idlen："+idlen);
    	Util.println("SM9数据解封装,入参de："+de_global);
    	Util.println("SM9数据解封装,入参delen："+delen);
    	Util.println("SM9数据解封装,入参keydatacipher："+keydatacipher);
    	Util.println("SM9数据解封装,入参keydatacipherlen："+keydatacipherlen);
    	
    	byte[] id_b=Util.TwoHexStr2Byte(id_global);
    	byte[] de_b=Util.TwoHexStr2Byte(de);
    	byte[] cipherdata_b=Util.TwoHexStr2Byte(web_data_out_list[3]);
    	int cipherdatalen=web_data_out_list[3].length()/2;
    	
    	int outflag=CLibrary.SM9.sg_decap(id_b,idlen,de_b, delen, cipherdata_b, cipherdatalen,cipher,cipherlen);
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
			return;
		}
    	Util.println("动态库解密得到的明文与原明文一致！");
    	
    	long de_p=Pointer.nativeValue(cipher);//释放空间
    	Native.free(de_p);
    	Pointer.nativeValue(cipher, 0);
	}
}
