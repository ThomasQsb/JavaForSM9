package SM9;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.ArrayList;

import com.sgcc.Util;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;

public class UnitTest {
	
	/**
	 * 单元测试交互界面函数
	 * 
	 * @param 无
	 *            
	 * @return int 0（继续）、1（退出）
	 */
	public static int Uinterface() {
		
		boolean runflag=true;
    	while (runflag) {
        	Util.println("---【单元测试】");
        	Util.println("	1、生成SM9签名主密钥对(1)");
        	Util.println("	2、生成SM9加解密主密钥对(2)");
        	Util.println("	3、生成SM9用户签名私钥(3)");
        	Util.println("	4、生成SM9用户解密私钥(4)");
        	Util.println("	5、SM9数据签名(5)");
        	Util.println("	6、SM9数据验签(6)");
        	Util.println("	7、SM9数据加密(7)");
        	Util.println("	8、SM9数据解密(8)");
        	Util.println("	9、SM9密钥封装(9)");
        	Util.println("	10、SM9密钥解封装(10)");
        	Util.println("	11、SM9密钥交换初始化(11)");
        	Util.println("	12、SM9计算共享密钥(12)");
        	Util.println("	13、ALL(13)");
        	Util.println("	返回(R\\r)");
        	Util.println("	退出(Q\\q)");
        	Util.println("请选择：");
        	InputStreamReader is=new InputStreamReader(System.in);
        	BufferedReader bR=new BufferedReader(is);
        	String indata="";
        	try {
				indata=bR.readLine();
			} catch (IOException e) {
				// TODO Auto-generated catch block
				e.printStackTrace();
			}
        	Util.println("选择了："+indata);
        	switch (indata) {
			case "1":	//生成SM9签名主密钥对
				
				break;
			case "2":	//生成SM9加解密主密钥对

				break;
			case "3":	//生成SM9用户签名私钥
				sg_userkeygen_s();
				break;
			case "4":	//生成SM9用户解密私钥
				sg_userkeygen_e();
				break;
			case "5":	//SM9数据签名
				sg_sign();
				break;
			case "6":	//SM9数据验签
				sg_verify();
				break;
			case "7":	//SM9数据加密
				sg_encrypt();
				break;
			case "8":	//SM9数据解密
				sg_decrypt();
				break;
			case "9":	//SM9密钥封装
				sg_encap();
				break;
			case "10":	//SM9密钥解封装
				sg_decap();
				break;
			case "11":	//SM9密钥交换初始化
				sg_agreenment_init();
				break;
			case "12":	//SM9计算共享密钥
				sg_agreenment();
				break;
			case "13":	//ALL
				sg_userkeygen_s();
				sg_userkeygen_e();
				sg_sign();
				sg_verify();
				sg_encrypt();
				sg_decrypt();
				sg_encap();
				sg_decap();
				sg_agreenment_init();
				sg_agreenment();
				break;
				
			case "R":
			case "r":
				return 0;
				
			case "Q":
			case "q":
				return 1;
				
			default:
				Util.println("输入错误请重新选择！");
				break;
			}
		
		
    	}
		return 2;
	}
	
	/**生成SM9用户签名私钥
	 
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void sg_userkeygen_s() {
		ArrayList testdata=Util.GetTXTLineData("//case//sg_userkeygen_s.txt");
		try {
				
			for (int i = 0; i < testdata.size(); i++) {
				String tempdata=testdata.get(i).toString();
				String[] indata=tempdata.split("\t");
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据开始>>>>>>>>>>>>>>>>>>");
				if (indata.length<6) {
					Util.println("第"+Integer.toString(i+1)+"组数据数量错误！","RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
				
				String id="11223344";
				int idlen=4;
				byte hid=(byte)Integer.parseInt("01");
				String ks="B036CB533448D8C9A617EB91269551BEB3DEE7BBD57AD4680EC9A23A88FD2677";
				int kslen=32;
				
				for (int j = 1; j < indata.length; j++) {
					if (!indata[j].equals("/")&&j==1) {
						id=indata[j];
					}
					if (!indata[j].equals("/")&&j==2) {
						idlen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==2) {
						idlen=(id.length()/2);
					}
					if (!indata[j].equals("/")&&j==3) {
						hid=(byte)Integer.parseInt(indata[j]);
					}
					if (!indata[j].equals("/")&&j==4) {
						ks=indata[j];
					}
					if (!indata[j].equals("/")&&j==5) {
						kslen=Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==5){
						kslen=ks.length()/2;
					}
				}
				
				Util.println("【入参1 用户标识】："+id);
				Util.println("【入参2 用户标识长度】："+idlen);
				Util.println("【入参3 私钥生成函数识别符】："+hid);
				Util.println("【入参2 签名主私钥】："+ks);
				Util.println("【入参3 签名主私钥数据长度】："+kslen);
				
		    	byte[] id_b=Util.TwoHexStr2Byte(id);//16进制字符串转字节数组
		    	byte[] ks_b=Util.TwoHexStr2Byte(ks);//16进制字符串转字节数组
		    	
		    	//定义出参
		    	Pointer ds=new Memory(10000);
		    	IntByReference dslen=new IntByReference();
		    	dslen.setValue(10000);
		    	
		    	int outflag=CLibrary.SM9.sg_userkeygen_s(id_b, idlen, hid, ks_b, kslen, ds, dslen);
		    	if (outflag!=1) {
					Util.println("生成SM9用户签名私钥失败！错误码："+outflag,"RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
		    	
		    	String ds_str=Util.byteToHex(ds.getByteArray(0,dslen.getValue()));//用户私钥出参由byte字节数组转化为16进制字符串
		    	Util.println("库文件生成SM9用户签名私钥成功！签名私钥："+ds_str);
				
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
		    	long ds_p=Pointer.nativeValue(ds);//释放pointer空间
		    	Native.free(ds_p);
		    	Pointer.nativeValue(ds, 0);
			}		
			
			Util.println("【【【【单元用例测试完成！】】】】");
			
		} catch (Exception e) {
			Util.println("【【【【单元用例异常结束！】】】】","RED");
			
		}
	}
	
	/**生成SM9用户解密私钥
	 
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void sg_userkeygen_e() {
		ArrayList testdata=Util.GetTXTLineData("//case//sg_userkeygen_e.txt");
		try {
				
			for (int i = 0; i < testdata.size(); i++) {
				String tempdata=testdata.get(i).toString();
				String[] indata=tempdata.split("\t");
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据开始>>>>>>>>>>>>>>>>>>");
				if (indata.length<6) {
					Util.println("第"+Integer.toString(i+1)+"组数据数量错误！","RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
				
				String id="426F62";
				int idlen=3;
				byte hid=(byte)Integer.parseInt("03");
				String ke="9A84B311CC4D5D7EC7384DBE7BAEB5ECD7EE45D21CE672296227048519125DD1";
				int kelen=32;
				
				for (int j = 1; j < indata.length; j++) {
					if (!indata[j].equals("/")&&j==1) {
						id=indata[j];
					}
					if (!indata[j].equals("/")&&j==2) {
						idlen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==2) {
						idlen=(id.length()/2);
					}
					if (!indata[j].equals("/")&&j==3) {
						hid=(byte)Integer.parseInt(indata[j]);
					}
					if (!indata[j].equals("/")&&j==4) {
						ke=indata[j];
					}
					if (!indata[j].equals("/")&&j==5) {
						kelen=Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==5){
						kelen=ke.length()/2;
					}
				}
				
				Util.println("【入参1 用户标识】："+id);
				Util.println("【入参2 用户标识长度】："+idlen);
				Util.println("【入参3 私钥生成函数识别符】："+hid);
				Util.println("【入参2 签名主私钥】："+ke);
				Util.println("【入参3 签名主私钥数据长度】："+kelen);
				
		    	byte[] id_b=Util.TwoHexStr2Byte(id);//16进制字符串转字节数组
		    	byte[] ke_b=Util.TwoHexStr2Byte(ke);//16进制字符串转字节数组
		    	
		    	//定义出参
		    	Pointer de=new Memory(10000);
		    	IntByReference delen=new IntByReference();
		    	delen.setValue(10000);
		    	
		    	int outflag=CLibrary.SM9.sg_userkeygen_e(id_b, idlen, hid, ke_b, kelen, de, delen);
		    	if (outflag!=1) {
					Util.println("生成SM9用户签名私钥失败！错误码："+outflag,"RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
		    	
		    	String de_str=Util.byteToHex(de.getByteArray(0,delen.getValue()));//用户私钥出参由byte字节数组转化为16进制字符串
		    	Util.println("库文件生成SM9用户签名私钥成功！签名私钥："+de_str);
				
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
		    	long ds_p=Pointer.nativeValue(de);//释放pointer空间
		    	Native.free(ds_p);
		    	Pointer.nativeValue(de, 0);
			}		
			
			Util.println("【【【【单元用例测试完成！】】】】");
			
		} catch (Exception e) {
			Util.println("【【【【单元用例异常结束！】】】】","RED");
			
		}
	}
	
	/**生成SM9数据签名
	 
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void sg_sign() {
		ArrayList testdata=Util.GetTXTLineData("//case//sg_sign.txt");
		try {
				
			for (int i = 0; i < testdata.size(); i++) {
				String tempdata=testdata.get(i).toString();
				String[] indata=tempdata.split("\t");
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据开始>>>>>>>>>>>>>>>>>>");
				if (indata.length<6) {
					Util.println("第"+Integer.toString(i+1)+"组数据数量错误！","RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
				
				String pubs="8135A5A0C53AB1FC44934914BD3D5715ABBADA748FFDC752BD2F800D936C4AA3671C5F0AAC2519A3351ECFEC11D9C1F305063EA9EA0170E40362CADF5FCE10A646902F5DBF488CEDC80CEF54D04A929DDC2F5603F7EEA7D2459ABA7CC0E018F82FFAF32F755ABBA771E2F7EF3701885588FDEC42EAED4E4A50406BC4E16839B4";
				int pubslen=128;
				String ds="2D5589D37DEE7745A081A6CA87EF5A2C704A3CED1428F33AA6B9EEFA3EFBFC21400B23A70F138399BC10C8D8E63F71ED900A84E909724B24247EAF683CE5B263";
				int dslen=64;
				String data="1122334455667788";
				int datalen=8;
				
				for (int j = 1; j < indata.length; j++) {
					if (!indata[j].equals("/")&&j==1) {
						pubs=indata[j];
					}
					if (!indata[j].equals("/")&&j==2) {
						pubslen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==2) {
						pubslen=(pubs.length()/2);
					}
					if (!indata[j].equals("/")&&j==3) {
						ds=indata[j];
					}
					if (!indata[j].equals("/")&&j==4) {
						dslen=Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==4){
						dslen=ds.length()/2;
					}
					if (!indata[j].equals("/")&&j==5) {
						data=indata[j];
					}
					if (!indata[j].equals("/")&&j==6) {
						datalen=Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==6){
						datalen=data.length()/2;
					}
				}
				
		    	Util.println("SM9数据签名,入参pubs："+pubs);
		    	Util.println("SM9数据签名,入参pubslen："+pubslen);
		    	Util.println("SM9数据签名,入参ds："+ds);
		    	Util.println("SM9数据签名,入参dslen："+dslen);
		    	Util.println("SM9数据签名,入参data："+data);
		    	Util.println("SM9数据签名,入参datalen："+datalen);
				
		    	byte[] ds_b=Util.TwoHexStr2Byte(ds);
		    	byte[] pubs_b=Util.TwoHexStr2Byte(pubs);
		    	byte[] data_b=Util.TwoHexStr2Byte(data);
		    	
		    	//定义出参
		    	Pointer cipher=new Memory(10000);
		    	IntByReference cipherlen=new IntByReference();
		    	cipherlen.setValue(10000);
		    	
		    	int outflag=CLibrary.SM9.sg_sign(pubs_b,pubslen,ds_b, dslen,data_b, datalen,cipher, cipherlen);
		    	if (outflag!=1) {
					Util.println("库文件SM9数据签名失败！错误码："+outflag,"RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
		    	
		    	String cipher_str=Util.byteToHex(cipher.getByteArray(0,cipherlen.getValue()));
		    	Util.println("库文件SM9数据签名成功！密文："+cipher_str);
				
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
		    	long de_p=Pointer.nativeValue(cipher);//释放空间
		    	Native.free(de_p);
		    	Pointer.nativeValue(cipher, 0);
			}		
			
			Util.println("【【【【单元用例测试完成！】】】】");
			
		} catch (Exception e) {
			Util.println("【【【【单元用例异常结束！】】】】","RED");
			
		}
	}
	
	/**生成SM9数据验签
	 
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void sg_verify() {
		ArrayList testdata=Util.GetTXTLineData("//case//sg_verify.txt");
		try {
				
			for (int i = 0; i < testdata.size(); i++) {
				String tempdata=testdata.get(i).toString();
				String[] indata=tempdata.split("\t");
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据开始>>>>>>>>>>>>>>>>>>");
				if (indata.length<6) {
					Util.println("第"+Integer.toString(i+1)+"组数据数量错误！","RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
				
				String id="426F62";
				int idlen=3;
				String pubs="8135A5A0C53AB1FC44934914BD3D5715ABBADA748FFDC752BD2F800D936C4AA3671C5F0AAC2519A3351ECFEC11D9C1F305063EA9EA0170E40362CADF5FCE10A646902F5DBF488CEDC80CEF54D04A929DDC2F5603F7EEA7D2459ABA7CC0E018F82FFAF32F755ABBA771E2F7EF3701885588FDEC42EAED4E4A50406BC4E16839B4";
				int pubslen=128;
				String data="1122334455667788";
				int datalen=8;
				String cipher="81F8D7A68E2D753C47542E5F55F426E759CEB586091A7571EC116023C3B6457B88F658FA5D06DDD52F48B597AC8359F80A08CC82BB947BA678338F20C3B5A8838CD51F351C45D775307CA0444E36B562492A12BCF6EB265BAE0104F7D6EAB280";
				int cipherlen=96;

				
				for (int j = 1; j < indata.length; j++) {
					if (!indata[j].equals("/")&&j==1) {
						id=indata[j];
					}
					if (!indata[j].equals("/")&&j==2) {
						idlen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==2) {
						idlen=(id.length()/2);
					}
					if (!indata[j].equals("/")&&j==3) {
						pubs=indata[j];
					}
					if (!indata[j].equals("/")&&j==4) {
						pubslen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==4) {
						pubslen=(pubs.length()/2);
					}
					if (!indata[j].equals("/")&&j==5) {
						data=indata[j];
					}
					if (!indata[j].equals("/")&&j==6) {
						datalen=Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==6){
						datalen=data.length()/2;
					}
					if (!indata[j].equals("/")&&j==7) {
						cipher=indata[j];
					}
					if (!indata[j].equals("/")&&j==8) {
						cipherlen=Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==8){
						cipherlen=cipher.length()/2;
					}
				}
				
		    	Util.println("SM9数据验证签名,入参id："+id);
		    	Util.println("SM9数据验证签名,入参idlen："+idlen);
		    	Util.println("SM9数据验证签名,入参pubs："+pubs);
		    	Util.println("SM9数据验证签名,入参pubs："+pubslen);
		    	Util.println("SM9数据验证签名,入参data："+data);
		    	Util.println("SM9数据验证签名,入参datalen："+datalen);
		    	Util.println("SM9数据验证签名,入参cipher："+cipher);
		    	Util.println("SM9数据验证签名,入参cipherlen："+cipherlen);
				
		    	byte[] id_b=Util.TwoHexStr2Byte(id);
		    	byte[] pubs_b=Util.TwoHexStr2Byte(pubs);
		    	byte[] data_b=Util.TwoHexStr2Byte(data);
		    	byte[] cipher_b=Util.TwoHexStr2Byte(cipher);
		    	    	
		       	int outflag=CLibrary.SM9.sg_verify(id_b, idlen,pubs_b,pubslen,data_b, datalen,cipher_b, cipherlen);
		    	if (outflag!=1) {
					Util.println("库文件SM9数据签名验证失败！错误码："+outflag,"RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}

		    	Util.println("库文件SM9数据签名验证成功！返回："+outflag);
				
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");

			}		
			
			Util.println("【【【【单元用例测试完成！】】】】");
			
		} catch (Exception e) {
			Util.println("【【【【单元用例异常结束！】】】】","RED");
			
		}
	}
	
	/**生成SM9数据加密	 
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void sg_encrypt() {
		ArrayList testdata=Util.GetTXTLineData("//case//sg_encrypt.txt");
		try {
				
			for (int i = 0; i < testdata.size(); i++) {
				String tempdata=testdata.get(i).toString();
				String[] indata=tempdata.split("\t");
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据开始>>>>>>>>>>>>>>>>>>");
				if (indata.length<6) {
					Util.println("第"+Integer.toString(i+1)+"组数据数量错误！","RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
				
				String id="426F62";
				int idlen=3;
				String pube="9F19FC31A05C261117E615F6D36B279C2371E9956FEEF9B754B84BCFE57C80007969393D4E460C61A5DEF37CC7AF2998521A8FC564EAAA307ED3CB4101709450";
				int pubelen=64;
				String data="1122334455667788";
				int datalen=8;
				int enmode=0;

				
				for (int j = 1; j < indata.length; j++) {
					if (!indata[j].equals("/")&&j==1) {
						id=indata[j];
					}
					if (!indata[j].equals("/")&&j==2) {
						idlen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==2) {
						idlen=(id.length()/2);
					}
					if (!indata[j].equals("/")&&j==3) {
						pube=indata[j];
					}
					if (!indata[j].equals("/")&&j==4) {
						pubelen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==4) {
						pubelen=(pube.length()/2);
					}
					if (!indata[j].equals("/")&&j==5) {
						data=indata[j];
					}
					if (!indata[j].equals("/")&&j==6) {
						datalen=Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==6){
						datalen=data.length()/2;
					}
					if (!indata[j].equals("/")&&j==7) {
						enmode=Integer.parseInt(indata[j]);
					}
				}
				
		    	//定义出参
		    	Pointer cipher=new Memory(10000);
		    	IntByReference cipherlen=new IntByReference();
		    	cipherlen.setValue(10000);
		    	
		    	Util.println("SM9数据加密,入参id："+id);
		    	Util.println("SM9数据加密,入参idlen："+idlen);
		    	Util.println("SM9数据加密,入参pube："+pube);
		    	Util.println("SM9数据加密,入参pubelen："+pubelen);
		    	Util.println("SM9数据加密,入参data："+data);
		    	Util.println("SM9数据加密,入参datalen："+datalen);
		    	Util.println("SM9数据加密,入参enmode："+enmode);
		    	
		    	byte[] id_b=Util.TwoHexStr2Byte(id);
		    	byte[] pube_b=Util.TwoHexStr2Byte(pube);
		    	byte[] data_b=Util.TwoHexStr2Byte(data);
		    	    	
		    	int outflag=CLibrary.SM9.sg_encrypt(id_b, idlen, pube_b, pubelen, data_b, datalen,enmode,cipher, cipherlen);
		    	if (outflag!=1) {
					Util.println("库文件SM9数据加密失败！错误码："+outflag,"RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
		    	
		    	String cipher_str=Util.byteToHex(cipher.getByteArray(0,cipherlen.getValue()));
		    	Util.println("库文件SM9数据加密成功！密文："+cipher_str);
		    	String temp=cipher_str;
		    	int templen=temp.length()/2;
		    	Util.println("库文件SM9数据加密成功！密文长度："+templen);
				
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");

			}		
			
			Util.println("【【【【单元用例测试完成！】】】】");
			
		} catch (Exception e) {
			Util.println("【【【【单元用例异常结束！】】】】","RED");
			
		}
	}
	
	/**生成SM9数据解密	 
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void sg_decrypt() {
		ArrayList testdata=Util.GetTXTLineData("//case//sg_decrypt.txt");
		try {
				
			for (int i = 0; i < testdata.size(); i++) {
				String tempdata=testdata.get(i).toString();
				String[] indata=tempdata.split("\t");
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据开始>>>>>>>>>>>>>>>>>>");
				if (indata.length<6) {
					Util.println("第"+Integer.toString(i+1)+"组数据数量错误！","RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
				
				String id="426F62";
				int idlen=3;
				String de="7B4035DA026BDE95B2BEA58E3AC50942720F0546D27E3CFDBC56D8A6D08B62C39AC336E2136517DB484876213B0364E34CAFF440DEBEC58F2A9E393A6E5F866C764CC279FCE25D668F3E19084ACCEC53D5799695E222D7398100805D9DA6256068F315058749FEEA1190D2DFA7C418BEC4D6317CED487D4032B6B67A5CF19CDC";
				int delen=128;
				String data="70CEBF44A13478182EE005AD679A5FDEFA396C96283A752ACD5F920DCAB98FD06F41A8E350D761AF028C1369CA13D826E2A9F09422A3673955BAE1FAAB46FADC28C5352D0EA0DD9EDEC7E3C91D153301A58220EDA9F3A47B496765A01B1F43B097CB84F6029CDCA61C596CF44FD22320";
				int datalen=112;
				int enmode=1;

				
				for (int j = 1; j < indata.length; j++) {
					if (!indata[j].equals("/")&&j==1) {
						id=indata[j];
					}
					if (!indata[j].equals("/")&&j==2) {
						idlen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==2) {
						idlen=(id.length()/2);
					}
					if (!indata[j].equals("/")&&j==3) {
						de=indata[j];
					}
					if (!indata[j].equals("/")&&j==4) {
						delen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==4) {
						delen=(de.length()/2);
					}
					if (!indata[j].equals("/")&&j==5) {
						data=indata[j];
					}
					if (!indata[j].equals("/")&&j==6) {
						datalen=Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==6){
						datalen=data.length()/2;
					}
					if (!indata[j].equals("/")&&j==7) {
						enmode=Integer.parseInt(indata[j]);
					}
				}
				
		    	//定义出参
		    	Pointer cipher=new Memory(10000);
		    	IntByReference cipherlen=new IntByReference();
		    	cipherlen.setValue(10000);
		    	
		    	Util.println("SM9数据解密,入参id："+id);
		    	Util.println("SM9数据解密,入参idlen："+idlen);
		    	Util.println("SM9数据解密,入参de："+de);
		    	Util.println("SM9数据解密,入参delen："+delen);
		    	Util.println("SM9数据解密,入参data："+data);
		    	Util.println("SM9数据解密,入参datalen："+datalen);
		    	Util.println("SM9数据解密,入参enmode："+enmode);
		    	
		    	byte[] id_b=Util.TwoHexStr2Byte(id);
		    	byte[] de_b=Util.TwoHexStr2Byte(de);
		    	byte[] data_b=Util.TwoHexStr2Byte(data);
		    	    	
		    	int outflag=CLibrary.SM9.sg_decrypt(id_b,idlen,de_b, delen, data_b, datalen,enmode,cipher,cipherlen);
		    	if (outflag!=1) {
					Util.println("库文件SM9数据解密失败！错误码："+outflag,"RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
		    	
		    	String cipher_str=Util.byteToHex(cipher.getByteArray(0,cipherlen.getValue()));
		    	Util.println("库文件SM9数据解密成功！解密后的明文为："+cipher_str); 
				
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");

			}		
			
			Util.println("【【【【单元用例测试完成！】】】】");
			
		} catch (Exception e) {
			Util.println("【【【【单元用例异常结束！】】】】","RED");
			
		}
	}
	
	/**生成SM9封装	 
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void sg_encap() {
		ArrayList testdata=Util.GetTXTLineData("//case//sg_encap.txt");
		try {
				
			for (int i = 0; i < testdata.size(); i++) {
				String tempdata=testdata.get(i).toString();
				String[] indata=tempdata.split("\t");
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据开始>>>>>>>>>>>>>>>>>>");
				if (indata.length<5) {
					Util.println("第"+Integer.toString(i+1)+"组数据数量错误！","RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
				
				String id="426F62";
				int idlen=3;
				String pube="2A807EBF147DD150559170A7A41DBB1C7DD3B9E6664277C56C6B627915506387506F1CB82184C3AB148547A543DDE9D71974A4A36E88D7F9C732F13543AD45F8";
				int pubelen=64;
				
				for (int j = 1; j < indata.length; j++) {
					if (!indata[j].equals("/")&&j==1) {
						id=indata[j];
					}
					if (!indata[j].equals("/")&&j==2) {
						idlen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==2) {
						idlen=(id.length()/2);
					}
					if (!indata[j].equals("/")&&j==3) {
						pube=indata[j];
					}
					if (!indata[j].equals("/")&&j==4) {
						pubelen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==4) {
						pubelen=(pube.length()/2);
					}

				}
				
		    	//定义出参
		    	Pointer cipher=new Memory(10000);
		    	IntByReference cipherlen=new IntByReference();
		    	cipherlen.setValue(10000);
		    	
		    	Pointer keydata=new Memory(10000);
		    	IntByReference keydatalen=new IntByReference();
		    	keydatalen.setValue(32);
		    	
		    	Util.println("SM9密钥封装,入参id："+id);
		    	Util.println("SM9密钥封装,入参idlen："+idlen);
		    	Util.println("SM9密钥封装,入参pube："+pube);
		    	Util.println("SM9密钥封装,入参pubelen："+pubelen);

		    	
		    	byte[] id_b=Util.TwoHexStr2Byte(id);
		    	byte[] pube_b=Util.TwoHexStr2Byte(pube);
		    	
		    	int outflag=CLibrary.SM9.sg_encap(id_b, idlen, pube_b, pubelen, keydata, keydatalen,cipher, cipherlen);
		    	if (outflag!=1) {
					Util.println("库文件SM9密钥封装失败！错误码："+outflag,"RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}  	
		    	String cipher_str=Util.byteToHex(cipher.getByteArray(0,cipherlen.getValue()));
		    	String keydata_str=Util.byteToHex(keydata.getByteArray(0,keydatalen.getValue()));
		    	Util.println("库文件SM9密钥封装成功！key明文："+keydata_str);
		    	Util.println("库文件SM9密钥封装成功！key密文："+cipher_str);
				
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");

			}		
			
			Util.println("【【【【单元用例测试完成！】】】】");
			
		} catch (Exception e) {
			Util.println("【【【【单元用例异常结束！】】】】","RED");
			
		}
	}
	
	/**生成SM9数据解封	 
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void sg_decap() {
		ArrayList testdata=Util.GetTXTLineData("//case//sg_decap.txt");
		try {
				
			for (int i = 0; i < testdata.size(); i++) {
				String tempdata=testdata.get(i).toString();
				String[] indata=tempdata.split("\t");
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据开始>>>>>>>>>>>>>>>>>>");
				if (indata.length<6) {
					Util.println("第"+Integer.toString(i+1)+"组数据数量错误！","RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
				
				String id="426F62";
				int idlen=3;
				String de="7B4035DA026BDE95B2BEA58E3AC50942720F0546D27E3CFDBC56D8A6D08B62C39AC336E2136517DB484876213B0364E34CAFF440DEBEC58F2A9E393A6E5F866C764CC279FCE25D668F3E19084ACCEC53D5799695E222D7398100805D9DA6256068F315058749FEEA1190D2DFA7C418BEC4D6317CED487D4032B6B67A5CF19CDC";
				int delen=128;
				String key="5DAFE14BC5DFCCF5B8F1595DFF6DBD36A9D984BD49C59B06B90EB1A14AAC0CA893825A736AE20B2A9D9941B7E60A9F2D37269A774B20D6FC1293B64D01570649";
				int keylen=64;

				
				for (int j = 1; j < indata.length; j++) {
					if (!indata[j].equals("/")&&j==1) {
						id=indata[j];
					}
					if (!indata[j].equals("/")&&j==2) {
						idlen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==2) {
						idlen=(id.length()/2);
					}
					if (!indata[j].equals("/")&&j==3) {
						de=indata[j];
					}
					if (!indata[j].equals("/")&&j==4) {
						delen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==4) {
						delen=(de.length()/2);
					}
					if (!indata[j].equals("/")&&j==5) {
						key=indata[j];
					}
					if (!indata[j].equals("/")&&j==6) {
						keylen=Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==6){
						keylen=key.length()/2;
					}
				}
				
		    	//定义出参
		    	Pointer cipher=new Memory(10000);
		    	IntByReference cipherlen=new IntByReference();
		    	cipherlen.setValue(10000);
		    	
		    	Util.println("SM9数据解封装,入参id："+id);
		    	Util.println("SM9数据解封装,入参idlen："+idlen);
		    	Util.println("SM9数据解封装,入参de："+de);
		    	Util.println("SM9数据解封装,入参delen："+delen);
		    	Util.println("SM9数据解封装,入参key："+key);
		    	Util.println("SM9数据解封装,入参keylen："+keylen);
		    	
		    	byte[] id_b=Util.TwoHexStr2Byte(id);
		    	byte[] de_b=Util.TwoHexStr2Byte(de);
		    	byte[] key_b=Util.TwoHexStr2Byte(key);
		    	
		    	int outflag=CLibrary.SM9.sg_decap(id_b,idlen,de_b, delen, key_b, keylen,cipher,cipherlen);
		    	if (outflag!=1) {
					Util.println("库文件SM9数据解封装失败！错误码："+outflag,"RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
		    	
		    	String cipher_str=Util.byteToHex(cipher.getByteArray(0,cipherlen.getValue()));
		    	int cipher_strlen=cipher_str.length()/2;
		    	Util.println("库文件SM9数据解封装成功！解密后的明文为："+cipher_str);   	
		    	Util.println("库文件SM9数据解封装成功！解密后的明文长度为："+cipher_strlen); 
				
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");

			}		
			
			Util.println("【【【【单元用例测试完成！】】】】");
			
		} catch (Exception e) {
			Util.println("【【【【单元用例异常结束！】】】】","RED");
			
		}
	}
	
	/**SM9密钥交换初始化	 
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void sg_agreenment_init() {
		ArrayList testdata=Util.GetTXTLineData("//case//sg_agreenment_init.txt");
		try {
				
			for (int i = 0; i < testdata.size(); i++) {
				String tempdata=testdata.get(i).toString();
				String[] indata=tempdata.split("\t");
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据开始>>>>>>>>>>>>>>>>>>");
				if (indata.length<5) {
					Util.println("第"+Integer.toString(i+1)+"组数据数量错误！","RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
				
				String id="908F32";
				int idlen=3;
				String pube="2A807EBF147DD150559170A7A41DBB1C7DD3B9E6664277C56C6B627915506387506F1CB82184C3AB148547A543DDE9D71974A4A36E88D7F9C732F13543AD45F8";
				int pubelen=64;
				
				for (int j = 1; j < indata.length; j++) {
					if (!indata[j].equals("/")&&j==1) {
						id=indata[j];
					}
					if (!indata[j].equals("/")&&j==2) {
						idlen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==2) {
						idlen=(id.length()/2);
					}
					if (!indata[j].equals("/")&&j==3) {
						pube=indata[j];
					}
					if (!indata[j].equals("/")&&j==4) {
						pubelen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==4) {
						pubelen=(pube.length()/2);
					}

				}
				
		    	//定义出参
		    	Pointer rtempS=new Memory(10000);
		    	IntByReference rtempSlen=new IntByReference();
		    	rtempSlen.setValue(10000);
		    	
		    	Pointer RtempP=new Memory(10000);
		    	IntByReference RtempPlen=new IntByReference();
		    	RtempPlen.setValue(10000);
		    	
		    	Util.println("SM9密钥交换初始化,入参idR："+id);
		    	Util.println("SM9密钥交换初始化,入参idRlen："+idlen);
		    	Util.println("SM9密钥交换初始化,入参pube："+pube);
		    	Util.println("SM9密钥交换初始化,入参pubelen："+pubelen);

		    	
		    	byte[] id_b=Util.TwoHexStr2Byte(id);
		    	byte[] pube_b=Util.TwoHexStr2Byte(pube);
		    	
		    	int outflag=CLibrary.SM9.sg_agreenment_init(id_b, idlen, pube_b, pubelen, rtempS, rtempSlen,RtempP, RtempPlen);
		    	if (outflag!=1) {
					Util.println("库文件SM9密钥交换初始化失败！错误码："+outflag,"RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}  	
		    	String rtempS_str=Util.byteToHex(rtempS.getByteArray(0,rtempSlen.getValue()));
		    	String RtempP_str=Util.byteToHex(RtempP.getByteArray(0,RtempPlen.getValue()));
		    	Util.println("库文件SM9密钥交换成功！r临时私钥："+rtempS_str);
		    	Util.println("库文件SM9密钥封装成功！R临时公钥："+RtempP_str);	
				
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");

			}		
			
			Util.println("【【【【单元用例测试完成！】】】】");
			
		} catch (Exception e) {
			Util.println("【【【【单元用例异常结束！】】】】","RED");
			
		}
	}
	
	/**SM9计算共享密钥
	 * @param 无
	 *            
	 * @return 无
	 */
	public static void sg_agreenment() {
		ArrayList testdata=Util.GetTXTLineData("//case//sg_agreenment.txt");
		try {
				
			for (int i = 0; i < testdata.size(); i++) {
				String tempdata=testdata.get(i).toString();
				String[] indata=tempdata.split("\t");
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据开始>>>>>>>>>>>>>>>>>>");
				if (indata.length<15) {
					Util.println("第"+Integer.toString(i+1)+"组数据数量错误！","RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}
				
				String pube="2A807EBF147DD150559170A7A41DBB1C7DD3B9E6664277C56C6B627915506387506F1CB82184C3AB148547A543DDE9D71974A4A36E88D7F9C732F13543AD45F8";
				int pubelen=64;
				int role=0;
				String id="426F62";
				int idlen=3;
				String de="3D3F42361C4713A0DF2C98569B1380AED801CAD74BD1B9A1AB505505E99C40D11AED835373D699032B143D72E0EEC3FB7602519D50465E7FF43F731FAC3219A487277B9AAA870F277C5B6E70AFAC9C1750EF23AC4418676F6DDF463BEA66D68C71D641F6FF76ACB38E182B485A84B404368E20878E8D6CFFC3F9C377A53CA39A";
				int delen=128;
				String rtempS="7A94E06E50A39594BE746A9FF690F72A50BC04724E0356902453CA92488FCABE";
				int rtempS_strlen=32;
				String RtempP="A5087ACAE294DE9407E70B45982D45C6F4B609ED16521E895BDB698C17130C8FAB91D294ADE6D2BA9CE6296B12F72F8FE33193FBA6AAD0F018024267F76FE3AB";
				int RtempP_strlen=64;
				String idR="908F32";
				int idRlen=3;
				String RB="14E8657E4B879394DA4A7F8F366DF102A902F396B3301686F5B42FC01D7F35A296DABF2213E558C206E6DC0DA7929FE464222A263C0927267826AECC555CA4B9";
				int RBlen=64;
				
				for (int j = 1; j < indata.length; j++) {
					if (!indata[j].equals("/")&&j==1) {
						pube=indata[j];
					}
					if (!indata[j].equals("/")&&j==2) {
						pubelen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==2) {
						pubelen=(pube.length()/2);
					}
					if (!indata[j].equals("/")&&j==3) {
						role= Integer.parseInt(indata[j]);
					}
					if (!indata[j].equals("/")&&j==4) {
						id=indata[j];
					}
					if (!indata[j].equals("/")&&j==5) {
						idlen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==5) {
						idlen=(id.length()/2);
					}
					if (!indata[j].equals("/")&&j==6) {
						de=indata[j];
					}
					if (!indata[j].equals("/")&&j==7) {
						delen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==7) {
						delen=(de.length()/2);
					}
					if (!indata[j].equals("/")&&j==8) {
						rtempS=indata[j];
					}
					if (!indata[j].equals("/")&&j==9) {
						rtempS_strlen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==9) {
						rtempS_strlen=(rtempS.length()/2);
					}
					if (!indata[j].equals("/")&&j==10) {
						RtempP=indata[j];
					}
					if (!indata[j].equals("/")&&j==11) {
						RtempP_strlen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==11) {
						RtempP_strlen=(RtempP.length()/2);
					}
					if (!indata[j].equals("/")&&j==12) {
						idR=indata[j];
					}
					if (!indata[j].equals("/")&&j==13) {
						idRlen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==13) {
						idRlen=(idR.length()/2);
					}
					if (!indata[j].equals("/")&&j==14) {
						RB=indata[j];
					}
					if (!indata[j].equals("/")&&j==15) {
						RBlen= Integer.parseInt(indata[j]);
					}else if(indata[j].equals("/")&&j==15) {
						RBlen=(RB.length()/2);
					}
					

				}
				
		    	//定义出参
		    	Pointer SKA=new Memory(10000);
		    	IntByReference SKAlen=new IntByReference();
		    	SKAlen.setValue(10000);
		    	
		    	Pointer S1=new Memory(10000);
		    	IntByReference S1len=new IntByReference();
		    	S1len.setValue(10000);
		    	Pointer S2B=new Memory(10000);
		    	IntByReference S2Blen=new IntByReference();
		    	S2Blen.setValue(10000);

		    	Util.println("SM9密钥交换,入参pube："+pube);
		    	Util.println("SM9密钥交换,入参pubelen："+pubelen);
		    	Util.println("SM9密钥交换,入参role："+role);
		    	Util.println("SM9密钥交换,入参id："+id);
		    	Util.println("SM9密钥交换,入参idlen："+idlen);
		    	Util.println("SM9密钥交换,入参用户私钥de："+de);
		    	Util.println("SM9密钥交换,入参delen："+delen);
		    	Util.println("SM9密钥交换,入参随机数r临时私钥rtempS："+rtempS);
		    	Util.println("SM9密钥交换,入参rtempS_strlen："+rtempS_strlen);
		    	Util.println("SM9密钥交换,入参随机数R临时公钥RtempP："+RtempP);
		    	Util.println("SM9密钥交换,入参RtempP_strlen："+RtempP_strlen);
		    	Util.println("SM9密钥交换,入参对方idR："+idR);
		    	Util.println("SM9密钥交换,入参对方idRlen："+idRlen);
		    	Util.println("SM9密钥交换,入参对方临时公钥RB："+RB);
		    	Util.println("SM9密钥交换,入参对方RBlen："+RBlen);
		    	
		    	byte[] pube_b=Util.TwoHexStr2Byte(pube);
		    	byte[] id_b=Util.TwoHexStr2Byte(id);
		    	byte[] de_b=Util.TwoHexStr2Byte(de);
		    	byte[] rtempS_b=Util.TwoHexStr2Byte(rtempS);
		    	byte[] RtempP_b=Util.TwoHexStr2Byte(RtempP);
		    	byte[] idR_b=Util.TwoHexStr2Byte(idR);
		    	byte[] RB_b=Util.TwoHexStr2Byte(RB);
		    	
		    	int outflag1=CLibrary.SM9.sg_agreenment(pube_b, pubelen, role,id_b, idlen, de_b,delen,rtempS_b, rtempS_strlen,RtempP_b, RtempP_strlen,idR_b, idRlen,RB_b,RBlen,SKA,SKAlen,S1,S1len,S2B,S2Blen);
		    	if (outflag1!=1) {
					Util.println("库文件SM9密钥交换失败！错误码："+outflag1,"RED");
					Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");
					continue;
				}  	
		    	String SKA_str=Util.byteToHex(SKA.getByteArray(0,SKAlen.getValue()));
		    	String S1_str=Util.byteToHex(S1.getByteArray(0,S1len.getValue()));
		    	String S2B_str=Util.byteToHex(S2B.getByteArray(0,S2Blen.getValue()));
		    	Util.println("库文件SM9密钥交换成功！协商密钥SK："+SKA_str);
		    	Util.println("库文件SM9密钥交换成功！协商哈希值A："+S1_str);
		    	Util.println("库文件SM9密钥封装成功！协商哈希值B："+S2B_str);	
				
				Util.println(">>>>>>>>>>>>>>>>>>【"+indata[0]+"】 第"+Integer.toString(i+1)+"组数据结束>>>>>>>>>>>>>>>>>>");

			}		
			
			Util.println("【【【【单元用例测试完成！】】】】");
			
		} catch (Exception e) {
			Util.println("【【【【单元用例异常结束！】】】】","RED");
			
		}
	}
	
	
}
