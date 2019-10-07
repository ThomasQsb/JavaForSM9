package com.webservice;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.Map;
import java.util.List;
import java.util.HashMap;
import javax.xml.namespace.QName;

import org.apache.axis.client.Call;
import org.apache.axis.client.Service;

import com.sun.org.apache.xalan.internal.xsltc.runtime.Parameter;

public class WS {

	
	//定义内部变量webservice地址和命名空间，外部可通过函数修改值
    private static String url ="http://192.168.1.99:8088/SM9.asmx";
    private static String namespace = "http://tempuri.org/";
    
    //设置webservice地址
    public static void SetUrl(String in_url) {
    	url=in_url;
    }
    
    //设置命名空间
    public static void SetNamespace(String in_namespace) {
    	namespace=in_namespace;
    }
    
    //获取webservice地址
    public static String GetUrl() {
    	return url;
    }
    
    //获取命名空间
    public static String GetNamespace() {
    	return namespace;
    }
    
	/*webservice底层发送函数
	 * 入参1:webservice接口函数名
	 * 入参2：字典类型，key为参数名称，value为参数值。将所有入参放在一个字典里
	 */
	public static String WSsend(String method,Map<String, String> param) {
        try {

	        Service service = new Service();  
	        Call call = (Call) service.createCall(); 
	        QName qname = new QName(namespace, method); //设置命名空间和需要调用的方法名
	        call.setOperationName(qname);
	        call.setTargetEndpointAddress(url);  
//	        call.setUseSOAPAction(true);
	        call.setTimeout(Integer.valueOf(60000));	//设置请求超时  
	        call.setSOAPActionURI(namespace + method);
	        
	        //添加接口入参，先命名parameter为空数组，当无入参时invoke需要传入空数组call.invoke(new Object[] {})
	        String[] paramater= {};
	        if (param!=null && param.size()>0) {
				List<String> list=new ArrayList<>();
				for (String keys : param.keySet()) {
					//根据字典的key值，依次添加入参名称，并将key对应的值加入列表里
			        call.addParameter(new QName(namespace,keys), org.apache.axis.encoding.XMLType.XSD_STRING, javax.xml.rpc.ParameterMode.IN);// 接口的参数  
					list.add(param.get(keys));
				}
				//将列表转为数组
				paramater = list.toArray(new String[list.size()]);
				
			}
	        
	        call.setReturnType(org.apache.axis.encoding.XMLType.XSD_STRING);//设置返回类型
	        String result = (String)call.invoke(qname,paramater);  
	        return result;
          } catch (Exception e) {  
         System.err.println(e.toString());  
         return "-10";
       }

	}
	
/**生成SM9加解密主密钥对
*	@请求参数
*	入参：无
*	@返回结果
*	返回码（-3,-2无法解出32字节数据,-1密码机连接失败,0失败，1成功）|主公钥|主公钥长度|主私钥|主私钥长度（32字节）
 * 
 */
	public static String sm9_genkey_e()
	{  
		String out=WSsend("sm9_genkey_e", null);
		return out;
	}
	
/**	生成SM9签名主密钥
*	@请求参数
*	入参：无
*	@返回结果
*	返回码（-2,-1密码机连接失败,0失败，1成功）|主公钥|主公钥长度|主私钥|主私钥长度（32字节）
 * 
 */
	public static String sm9_genkey_s()
	{  
		String out=WSsend("sm9_genkey_s", null);
		return out;
	}
	

/**	生成SM9用户解密私钥
 * @param id 用户标识。
 * @param idlen 用户标识长度。
 * @param hid 私钥生成函数识别符。
 * @param ke	解密主私钥。
 * @param kelen	解密主私钥数据长度(32字节)。
 * @return
 * 返回码（-4，-3函数识别符格式错误，-2处理32字节主私钥失败，-1密码机连接失败，0失败，1成功）|用户解密私钥|用户解密私钥数据长度
 */
	public static String sm9_userkeygen_e(String id,String idlen,String hid,String ke,String kelen) {
		
		Map<String, String> indata=new HashMap<String,String>();
		indata.put("id", id);
		indata.put("idlen", idlen);
		indata.put("hid", hid);
		indata.put("ke", ke);
		indata.put("kelen", kelen);
		
		return WSsend("sm9_userkeygen_e", indata);
		
	}
	
	
/**	生成SM9用户签名私钥
 * @param id 用户标识。
 * @param idlen 用户标识长度。
 * @param ks	签名主私钥。
 * @param kslen	签名主私钥数据长度(32字节)。
 * @return
 * 返回码（-3，-2处理32字节主私钥失败,-1密码机连接失败,0失败，1成功）|用户签名私钥|用户签名私钥数据长度
 */
	public static String sm9_userkeygen_s(String id,String idlen,String ks,String kslen) {
		
		Map<String, String> indata=new HashMap<String,String>();
		indata.put("id", id);
		indata.put("idlen", idlen);
		indata.put("ks", ks);
		indata.put("kslen", kslen);
		
		return WSsend("sm9_userkeygen_s", indata);
		
	}
	
	
/**	SM9数据签名
 * 
 * @param pubs 签名主密钥的公钥 
 * @param pubslen 签名主公钥数据长度
 * @param ds	用户签名私钥。
 * @param dslen	用户签名私钥数据长度。
 * @param msg	待签名数据。
 * @param msglen	[IN] 待签名数据长度。
 * @return
 * 返回码（-2，-1密码机连接失败,0失败，1成功）|签名值|签名值数据长度
 */
	public static String sm9_sign(String pubs,String pubslen,String ds,String dslen,String msg,String msglen) {
		
		Map<String, String> indata=new HashMap<String,String>();
		indata.put("pubs", pubs);
		indata.put("pubslen", pubslen);
		indata.put("ds", ds);
		indata.put("dslen", dslen);
		indata.put("msg", msg);
		indata.put("msglen", msglen);
		
		return WSsend("sm9_sign", indata);
		
	}
	
	
/**	SM9数据验签
 * 
 * @param id	[IN] 用户标识。
 * @param idlen	[IN] 用户标识长度。
 * @param pubs	[IN] 签名主公钥。
 * @param pubslen	[IN] 签名主公钥数据长度。
 * @param msg	[IN] 待验签数据。
 * @param msglen	[IN] 待验签数据长度。
 * @param signdata	[IN] 待验签的签名值数据。
 * @param signdatalen	[IN] 待验签的签名值数据长度。
 * @return
 * 返回码（-4,-3其他错误，-2无效的输入数据,-1密码机连接失败,0失败，1成功）
 */
	public static String sm9_verify(String id,String idlen,String pubs,String pubslen,String msg,String msglen,String signdata,String signdatalen) {
		
		Map<String, String> indata=new HashMap<String,String>();
		indata.put("id", id);
		indata.put("idlen", idlen);
		indata.put("pubs", pubs);
		indata.put("pubslen", pubslen);
		indata.put("msg", msg);
		indata.put("msglen", msglen);
		indata.put("signdata", signdata);
		indata.put("signdatalen", signdatalen);
		
		return WSsend("sm9_verify", indata);
		
	}
	
	
/**	SM9数据加密
 * 
 * @param id	[IN] 用户标识。
 * @param idlen	[IN] 用户标识长度。
 * @param pube	[IN] 加密主公钥。
 * @param pubelen	[IN] 加密主公钥数据长度。
 * @param data	[IN] 待加密数据。
 * @param datalen	[IN] 待加密数据长度。
 * @param enmode	[IN] 用户加密密钥的加密模式0KDF，1sm4
 * @param hid	[IN] 用户加密密钥标识2交换密钥，3解密密钥
 * @return
 * 返回码（-3,-2无效的输入数据，-1密码机连接失败,0失败，1成功）|加密后的密文数据|加密后的密文数据长度
 */
	public static String sm9_encrypt(String id,String idlen,String pube,String pubelen,String data,String datalen,String enmode,String hid) {
		
		Map<String, String> indata=new HashMap<String,String>();
		indata.put("id", id);
		indata.put("idlen", idlen);
		indata.put("pube", pube);
		indata.put("pubelen", pubelen);
		indata.put("data", data);
		indata.put("datalen", datalen);
		indata.put("enmode", enmode);
		indata.put("hid", hid);
		
		return WSsend("sm9_encrypt", indata);
		
	}
	
/**	SM9数据解密
 * 
 * @param id	[IN] 用户标识。
 * @param idlen	[IN] 用户标识长度。
 * @param de	[IN] 用户解密私钥。
 * @param delen	[IN] 用户解密私钥数据长度。
 * @param cipher	[IN] 待解密的密文数据（c1、c3、c2）。
 * @param cipherlen	[IN] 待解密的密文数据长度。
 * @param enmode	[IN] 用户加密密钥的加密模式0KDF，1sm4
 * @return
 * 返回码（-3,-2无效的输入数据，-1密码机连接失败,0失败，1成功）|解密后的明文数据|解密后的明文数据长度
 */
	public static String sm9_decrypt(String id,String idlen,String de,String delen,String cipher,String cipherlen,String enmode) {
		
		Map<String, String> indata=new HashMap<String,String>();
		indata.put("id", id);
		indata.put("idlen", idlen);
		indata.put("de", de);
		indata.put("delen", delen);
		indata.put("cipher", cipher);
		indata.put("cipherlen", cipherlen);
		indata.put("enmode", enmode);
		
		return WSsend("sm9_decrypt", indata);
		
	}
	
/**	SM9密钥封装
 * 
 * @param id	[IN] 用户标识。
 * @param idlen	[IN] 用户标识长度
 * @param pube	[IN] 加密主公钥
 * @param pubelen	[IN] 加密主公钥数据长度
 * @param enmode	[IN] 用户密钥的标识符
 * @param ikeylen	[IN] 需封装的密钥长度。
 * @return
 * 返回码（-3,-2无效的输入数据，-1密码机连接失败,0失败，1成功）|封装的密钥明文数据|封装的密钥明文数据长度|密钥封装后的密文数据|密钥封装后的密文数据长度
 */
	public static String sm9_encap(String id,String idlen,String pube,String pubelen,String enmode,String ikeylen) {
		
		Map<String, String> indata=new HashMap<String,String>();
		indata.put("id", id);
		indata.put("idlen", idlen);
		indata.put("pube", pube);
		indata.put("pubelen", pubelen);
		indata.put("enmode", enmode);
		indata.put("ikeylen", ikeylen);
		
		return WSsend("sm9_encap", indata);
		
	}
	
/**	SM9密钥解封装
 * 
 * @param id	[IN] 用户标识。
 * @param idlen	[IN] 用户标识长度。
 * @param de	[IN] 用户解密私钥。
 * @param delen	[IN] 用户解密私钥数据长度。
 * @param cipher	[IN] 需要解封的密文数据。
 * @param cipherlen	[IN] 需要解封的密文数据长度。
 * @param ikeylen	[IN] 被封装的密钥长度。
 * @return
 * 返回码（-3,-2无效的输入数据，-1密码机连接失败,0失败，1成功）|解封后的密钥|解封后的密钥长度
 */
	public static String sm9_decap(String id,String idlen,String de,String delen,String cipher,String cipherlen,String ikeylen) {
		
		Map<String, String> indata=new HashMap<String,String>();
		indata.put("id", id);
		indata.put("idlen", idlen);
		indata.put("de", de);
		indata.put("delen", delen);
		indata.put("cipher", cipher);
		indata.put("cipherlen", cipherlen);
		indata.put("ikeylen", ikeylen);
		
		return WSsend("sm9_decap", indata);
		
	}
	
/**	SM9发起方开始发起协商UE
 * 
 * @param id	[IN] 响应方用户标识。
 * @param idlen	[IN] 响应方用户标识长度。
 * @param pube	[IN] 加密主公钥。
 * @param pubelen	[IN] 加密主公钥长度。
 * @param hid	[IN] 响应方标识符(响应方的加密私钥生成函数识别符，由KGC选择并公开，长度为一个字节)
 * @return
 * 返回码（-3,-2无效的输入数据，-1密码机连接失败,0失败，1成功）|用于密钥协商的临时加密主公钥|用于密钥协商的临时加密主公钥长度|密钥上下文（上下文内需保存用于密钥协商而用到的随机数）|密钥上下文（上下文内需保存用于密钥协商而用到的随机数）长度
 */
	public static String sm9_consult_request1(String id,String idlen,String pube,String pubelen,String hid) {
		
		Map<String, String> indata=new HashMap<String,String>();
		indata.put("id", id);
		indata.put("idlen", idlen);
		indata.put("pube", pube);
		indata.put("pubelen", pubelen);
		indata.put("hid", hid);
		
		return WSsend("sm9_consult_request1", indata);
		
	}
	
/**	SM9发起方第二次发起协商UG
 * 
 * @param keylen	待协商密钥的长度
 * @param id_req	发起方的用户标识（在SM9中，实际为发起方用户的公钥）
 * @param idlen_req	发起方用户标识长度，字节数（1-3072）
 * @param id_res	响应方用户标识（在SM9中，实际为响应方用户的公钥）
 * @param idlen_res	响应方用户标识长度， 字节数（1-3072）
 * @param pube	加密主密钥公钥
 * @param pubelen	加密主密钥公钥长度
 * @param de_req	发起方用户私钥
 * @param delen_req	发起方用户私钥长度，字节数
 * @param RB	发起方调用UF指令生成的数据
 * @param RB_len	响应方使用UF命令生成的长度，字节数
 * @param SB	发起方调用UF指令生成的数据	
 * @param SB_len	响应方使用UF命令生成的长度，字节数
 * @param RA	发起方调用UE指令生成的数据	
 * @param RA_len	发起方调用UE命令生成的长度，字节数
 * @param key_res	密钥协商上下文（上下文内需保存用于密钥协商而用到的随机数），UE指令生成
 * @param key_res_len	密钥协商上下文长度,UE指令生成的，字节数
 * @return
 * 返回码（-3,-2无效的输入数据，-1密码机连接失败,0失败，1成功）|发起方输出的SA（A用户协商出来的密钥）。需要在下一步发送给响应方用于验证密钥协商的正确性|发起方输出的SA长度，字节数（A用户协商出来的密钥）|用于存放密钥协商上下文（发起方用户协商出来的密钥）|密钥协商上下文长度
 */
	public static String sm9_consult_request2(String keylen,String id_req,String idlen_req,String id_res,String idlen_res,String pube,String pubelen,String de_req	,String delen_req	,String RB	,String RB_len	,String SB	,String SB_len	,String RA	,String RA_len	,String key_res	,String key_res_len	) {
		
		Map<String, String> indata=new HashMap<String,String>();
		indata.put("keylen", keylen);
		indata.put("id_req", id_req);
		indata.put("idlen_req", idlen_req);
		indata.put("id_res", id_res);
		indata.put("idlen_res", idlen_res);
		indata.put("pube", pube);
		indata.put("pubelen", pubelen);
		indata.put("de_req", de_req);
		indata.put("delen_req", delen_req);
		indata.put("RB", RB);
		indata.put("RB_len", RB_len);
		indata.put("SB", SB);
		indata.put("SB_len", SB_len);
		indata.put("RA", RA);
		indata.put("RA_len", RA_len);
		indata.put("key_res", key_res);
		indata.put("key_res_len", key_res_len);
		
		return WSsend("sm9_consult_request2", indata);
		
	}
	
	
/**	SM9响应方第一次接受协商UF
 * 
 * @param keylen	待协商密钥的长度
 * @param hid_req	发起方标识符（发起方用户加密私钥生成函数识别符，由KGC选择并公开。 长度为一个字节。）02
 * @param id_req	发起方的用户标识（在SM9中，实际为发起方用户的公钥）
 * @param idlen_req	发起方用户标识长度，字节数（1-3072）
 * @param id_res	响应方用户标识（在SM9中，实际为响应方用户的公钥）
 * @param idlen_res	响应方用户标识长度， 字节数（1-3072）
 * @param pube	加密主密钥公钥
 * @param pubelen	加密主密钥公钥长度
 * @param de_res	响应方用户私钥
 * @param delen_res	加密主密钥公钥长度
 * @param RA	发起方调用UE指令生成的，用于密钥协商的临时加密主公钥
 * @param RA_len	发起方调用UE指令生成的，用于密钥协商的临时加密主公钥长度，字节数
 * @return
 * 返回码（-3,-2无效的输入数据，-1密码机连接失败,0失败，1成功）|响应方输出的RB需要在下一步发送给发起方|响应方输出的RB长度，字节数|响应方输出的SB需要在下一步发送给发起方|响应方输出的SB长度，字节数|响应方输出的S2，验证密钥协商正确时使用|响应方输出的S2长度，字节数|用于存放密钥协商的上下文（SKB）|待协商密钥的长度
 */
	public static String sm9_consult_response1(String keylen,String hid_req,String id_req,String idlen_req,String id_res,String idlen_res,String pube,String pubelen	,String de_res	,String delen_res	,String RA	,String RA_len	) {
		
		Map<String, String> indata=new HashMap<String,String>();
		indata.put("keylen", keylen);
		indata.put("hid_req", hid_req);
		indata.put("id_req", id_req);
		indata.put("idlen_req", idlen_req);
		indata.put("id_res", id_res);
		indata.put("idlen_res", idlen_res);
		indata.put("pube", pube);
		indata.put("pubelen", pubelen);
		indata.put("de_res", de_res);
		indata.put("delen_res", delen_res);
		indata.put("RA", RA);
		indata.put("RA_len", RA_len);
		
		return WSsend("sm9_consult_response1", indata);
		
	}
	
/**	SM9响应方验证密钥的正确性UH
 * 
 * @param S2	[IN] UF命令生成S2数据
 * @param S2len	[IN] UF命令生成S2长度，字节数
 * @param SA	[IN] UG命令生成SA数据
 * @param SAlen	[IN] UG命令生成SA长度，字节数 
 * @return
 * 返回码（-3,-2无效的输入数据，-1密码机连接失败,0失败，1成功）
 */
	public static String sm9_consult_response2(String S2,String S2len,String SA,String SAlen) {
		
		Map<String, String> indata=new HashMap<String,String>();
		indata.put("S2", S2);
		indata.put("S2len", S2len);
		indata.put("SA", SA);
		indata.put("SAlen", SAlen);
		
		return WSsend("sm9_consult_response2", indata);
		
	}
	
	
}
