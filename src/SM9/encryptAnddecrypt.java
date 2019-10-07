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

public class encryptAnddecrypt {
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
	 * 加密解密函数测试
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
		//加密解密异常流程测试开始---------
		encrypt(0,30);
		//1、加密函数公钥错误
		//定义入参
    	int idlen=id_global.length()/2;
    	String pube=Util.GetRandom(64);
    	int pubelen=pube.length()/2;
    	String data=paindata_global;
    	int datalen=data.length()/2;
    	int enmode=0;
    			    	
    	//定义出参
    	Pointer outdata=new Memory(10000);
    	IntByReference outdatalen=new IntByReference();
    	outdatalen.setValue(10000);
    	
    	Util.println("SM9数据加密,入参id："+id_global);
    	Util.println("SM9数据加密,入参idlen："+idlen);
    	Util.println("SM9数据加密,入参pube："+pube);
    	Util.println("SM9数据加密,入参pubelen："+pubelen);
    	Util.println("SM9数据加密,入参data："+data);
    	Util.println("SM9数据加密,入参datalen："+datalen);
    	Util.println("SM9数据加密,入参enmode："+enmode);
    	
    	byte[] id_b=Util.TwoHexStr2Byte(id_global);
    	byte[] pube_b=Util.TwoHexStr2Byte(pube);
    	byte[] data_b=Util.TwoHexStr2Byte(data);
    	
    	int outflag=CLibrary.SM9.sg_encrypt(id_b, idlen, pube_b, pubelen, data_b, datalen,enmode,outdata, outdatalen);
    	if (outflag!=0) {
			Util.println("1库文件SM9数据加密错误公钥失败！错误码："+outflag);
			return;
		}
		//2、解密使用错误的解密私钥
    	int ciphdata_globallen=ciphdata_global.length()/2;
    	int delen=de_global.length()/2;
    	Util.println("SM9数据解密,入参id："+id_global);
    	Util.println("SM9数据解密,入参idlen："+idlen);
    	Util.println("SM9数据解密,入参de："+de_global);
    	Util.println("SM9数据解密,入参delen："+delen);
    	Util.println("SM9数据解密,入参data："+ciphdata_global);
    	Util.println("SM9数据解密,入参datalen："+ciphdata_globallen);
    	Util.println("SM9数据解密,入参enmode："+enmode);
    	
    	byte[] de_b=Util.TwoHexStr2Byte(Util.GetRandom(128));
    	byte[] cipherdata_b=Util.TwoHexStr2Byte(ciphdata_global);
    	
    	int outflag1=CLibrary.SM9.sg_decrypt(id_b,idlen,de_b, delen, cipherdata_b, ciphdata_globallen,enmode,outdata,outdatalen);
    	if (outflag1!=0) {
			Util.println("2库文件SM9数据解密错误数据失败！错误码："+outflag1);
			return;
		}
    	//3、解密的密文错误
    	Util.println("SM9数据解密,入参id："+id_global);
    	Util.println("SM9数据解密,入参idlen："+idlen);
    	Util.println("SM9数据解密,入参de："+de_global);
    	Util.println("SM9数据解密,入参delen："+delen);
    	Util.println("SM9数据解密,入参data："+Util.GetRandom(ciphdata_globallen));
    	Util.println("SM9数据解密,入参datalen："+ciphdata_globallen);
    	Util.println("SM9数据解密,入参enmode："+enmode);
    	cipherdata_b=Util.TwoHexStr2Byte(Util.GetRandom(ciphdata_globallen));
    	int outflag11=CLibrary.SM9.sg_decrypt(id_b,idlen,de_b, delen, cipherdata_b, ciphdata_globallen,enmode,outdata,outdatalen);
    	if (outflag11!=0) {
			Util.println("3库文件SM9数据解密错误数据失败！错误码："+outflag11);
			return;
		}
		
		//加密解密异常流程测试结束---------
		//数据遍历测试开始
		//生成id随机数
		for (int i = 1; i < 1900; i++) {
			
			Util.println("=============SM9加解密函数数据遍历测试，测试数据长度为："+i);
			id_global=Util.GetRandom(i);
			//根据用户id生成用户解密私钥
			sg_userkeygen_e_lib(id_global, "3", ke_global);
			//KDF 模式加密解密
			encrypt(0,i);
			//sm4模式加密解密
			encrypt(1,i);
			//解密函数
			Decrypt(0,i);
			Decrypt(1,i);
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
			return;
		}
    	Util.println("webservice解密得到的明文与库加密的明文一致！");
    	paindata_global=data;
    	ciphdata_global=cipher_str;
    	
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
	public static void Decrypt(int mode,int ilen) {
    	//调用动态库，进行加密计算
    	//定义入参
    	int idlen=id_global.length()/2;
    	String pube=pube_global;
    	int pubelen=pube_global.length()/2;
    	String data=Util.GetRandom(ilen);
    	int datalen=data.length()/2;
    	int enmode=mode;
    	int hid=3;
    	
    	//webservice,进行加密
    	String de=de_global;
		int delen=de.length()/2;
		Util.println("wsSM9数据解密,入参id："+id_global);
    	Util.println("wsSM9数据解密,入参idlen："+idlen);
    	Util.println("wsSM9数据解密,入参pube："+pube);
    	Util.println("wsSM9数据解密,入参pubelen："+pubelen);
    	Util.println("wsSM9数据解密,入参data："+data);
    	Util.println("wsSM9数据解密,入参datalen："+datalen);
    	Util.println("wsSM9数据解密,入参enmode："+enmode);
    	Util.println("wsSM9数据解密,入参hid："+hid);
		
		String web_data_out=WS.sm9_encrypt(id_global, Integer.toString(idlen), pube, Integer.toString(pubelen), data, Integer.toString(datalen),Integer.toString(enmode),Integer.toString(hid));
    	String[] web_data_out_list=web_data_out.split("\\|");
    	//如果返回值数组第一个值不为1（成功），返回失败码，并退出
    	if (!web_data_out_list[0].equals("1")) {
			Util.println("webservice SM9加密失败！错误码："+web_data_out_list[0]);
			return;
		}
    	
    	Util.println("webservice SM9加密成功！密文："+web_data_out_list[1]);
   	
    	//定义出参
    	Pointer cipher=new Memory(10000);
    	IntByReference cipherlen=new IntByReference();
    	cipherlen.setValue(10000);
    	
    	Util.println("SM9数据解密,入参id："+id_global);
    	Util.println("SM9数据解密,入参idlen："+idlen);
    	Util.println("SM9数据解密,入参de："+de_global);
    	Util.println("SM9数据解密,入参delen："+delen);
    	Util.println("SM9数据解密,入参data："+web_data_out_list[1]);
    	Util.println("SM9数据解密,入参datalen："+web_data_out_list[2]);
    	Util.println("SM9数据解密,入参enmode："+enmode);
    	
    	byte[] id_b=Util.TwoHexStr2Byte(id_global);
    	byte[] de_b=Util.TwoHexStr2Byte(de);
    	byte[] cipherdata_b=Util.TwoHexStr2Byte(web_data_out_list[1]);
    	int cipherdatalen=web_data_out_list[1].length()/2;
    	
    	int outflag=CLibrary.SM9.sg_decrypt(id_b,idlen,de_b, delen, cipherdata_b, cipherdatalen,enmode,cipher,cipherlen);
    	if (outflag!=1) {
			Util.println("库文件SM9数据解密失败！错误码："+outflag);
			return;
		}
    	
    	String cipher_str=Util.byteToHex(cipher.getByteArray(0,cipherlen.getValue()));
    	Util.println("库文件SM9数据解密成功！解密后的明文为："+cipher_str);   		
    	//比较动态库解密得到的明文与原明文一致
    	if (!cipher_str.equals(data)) {
			Util.println("动态库解密得到的明文与原明文不一致！");
			return;
		}
    	Util.println("动态库解密得到的明文与原明文一致！");
    	
    	long de_p=Pointer.nativeValue(cipher);//释放空间
    	Native.free(de_p);
    	Pointer.nativeValue(cipher, 0);

	}	
}
