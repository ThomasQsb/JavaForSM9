package com.sgcc;

import java.util.Random;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.file.DirectoryIteratorException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;

//import org.bouncycastle.asn1.ocsp.Request;
import org.omg.CORBA.Current;

import com.sun.org.apache.bcel.internal.generic.NEW;
import com.sun.xml.internal.fastinfoset.algorithm.HexadecimalEncodingAlgorithm;

import java.util.Random;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.locks.Lock;
import java.util.Date;
import javax.xml.crypto.Data;
import java.util.regex.*;

public class Util {
	
	/**
	 * 生成16进制随机数
	 * @param randomSize
	 * 			int 需要生成的随机数字节数
	 * @return string 随机数
	 */
	public static String GetRandom(int randomSize) {
		
		String outRandom="";
		for (int i = 0; i < randomSize*2; i++) {
			outRandom=outRandom+Integer.toHexString(new Random().nextInt(16));
		}
	
		return outRandom.toUpperCase();
	}
	
	
	/**
	 * 16进制字符串转byte数组,字符串两两为一个字节转换
	 * 
	 * @param indata
	 *            String 需要转换的16进制字符串
	 * @return byte[] byte数组
	 */
	public static byte[] TwoHexStr2Byte(String indata) {
//		if (indata.isEmpty()||indata.length()%2!=0) {
//			throw new IllegalArgumentException(
//					"Argument indata ( String ) is null or Can't be divisible by 2! ");
//		}
		if (indata.length()%2!=0) {
			throw new IllegalArgumentException(
					"Argument indata can't be divisible by 2! ");
		}
		
		if (indata.isEmpty()) {
			//入参为空，返回空指针
			return null;
		}
		
		indata=indata.toUpperCase();
		int times = indata.length()/2;
		byte[] outdata=new byte[times];
		String stmp = "";
		for (int n = 0; n < times; n++) {
			outdata[n]=(byte)Integer.parseInt((indata.substring(n*2, n*2+2)), 16); 

		}
		return outdata;
	}
	
	
	/**
	 * 字节数组转换为十六进制字符串
	 * 
	 * @param b
	 *            byte[] 需要转换的字节数组
	 * @return String 十六进制字符串
	 */
	public static String byteToHex(byte b[]) {
		if (b == null) {
			throw new IllegalArgumentException(
					"Argument b ( byte array ) is null! ");
		}
		String hs = "";
		String stmp = "";
		for (int n = 0; n < b.length; n++) {
			stmp = Integer.toHexString(b[n] & 0xff);
			if (stmp.length() == 1) {
				hs = hs + "0" + stmp;
			} else {
				hs = hs + stmp;
			}
		}
		return hs.toUpperCase();
	}
	
	/**
	 * byte转ASCII码字符串
	 * 
	 * @param indataString
	 *            byte[] 需要转换的字节数组
	 * @return String ASCII字符串
	 */
	public static String Byte2AsciiStr(byte[] indataString) {
		if (indataString == null) {
			throw new IllegalArgumentException(
					"Argument indataString ( byte array ) is null! ");
		}
		String outdataString = "";
		for (int i = 0; i < indataString.length; i++) {
			outdataString = outdataString + (char) indataString[i];
		}
		return outdataString;
	}
	
	/**
	 * 获取指定TXT文件的内容，路径固定位当前工程主目录，需要获取子文件夹下内容，文件名格式为“//case//ConnectHSM.txt”
	 * @param filedir 文件名，包含路径
	 * @return ArrayList 行内容列表
	 */
	public static ArrayList GetTXTLineData(String filedir) {
		try {
			String currentpath=System.getProperty("user.dir");
			File filename=new File(currentpath+filedir);
			BufferedReader br=new BufferedReader(new InputStreamReader(new FileInputStream(filename)));
			ArrayList testdata=new ArrayList();
			
			String tempdata="";
			tempdata=br.readLine();
			
			while (tempdata!=null) {
				testdata.add(tempdata);
				tempdata=br.readLine();
			}
			return testdata;
		} catch (Exception e) {
			// TODO: handle exception
			return null;
		}
		
	}
	
	public static String fileString = null;
	
	private static Lock lock=new ReentrantLock();  

	private static HashMap<String, String> map_font =
			  new HashMap<String, String>() {
				 {
					 put("", "00"); 
					 put("BLA", "30"); 
					 put("RED", "31"); 
					 put("GRE", "32"); 
					 put("YEL", "33");
					 put("BLU", "34"); 
					 put("MAG", "35");
					 put("CYA", "36"); 
					 put("WHI", "37");
				 }
			 };
			 
	 private static HashMap<String, String> map_back =
			  new HashMap<String, String>() {
				 {
					 put("", "00"); 
					 put("BLA", "40"); 
					 put("RED", "41"); 
					 put("GRE", "42"); 
					 put("YEL", "43");
					 put("BLU", "44"); 
					 put("MAG", "45");
					 put("CYA", "46"); 
					 put("WHI", "47");
				 }
			 };
	
	/**
	 * 打印并保存log到工程主路径的log文件夹
	 * 【字体颜色，背景颜色为可选项，以逗号形式与inputdata隔开】 
	 * @param inputdata  
	 *           String 需要输出的字符串[，字体颜色，背景颜色]颜色代码{BLA（黑色），RED（红色），GRE（绿色），YEL（黄色），BLU（蓝色），MAG（洋红），CYA（青色），WHI（白色）}
	 * @return String ASCII字符串
	 */
	public static void println(String... inputdata) {

		String indata=inputdata[0];
		String font="";
		String background="";
		
		//判断颜色
    	Pattern p=Pattern.compile("RED|BLA|GRE|YEL|BLU|MAG|CYA|WHI");  	
		
		for (int i = 1; i < inputdata.length; i++) {
			Matcher m=p.matcher(inputdata[i]);
			if (!m.matches()) {
				indata=indata+inputdata[i];
				continue;
			}
			//多个颜色入参，只保留前两个，后边的抛掉
			if (font.equals("")) {
				font=inputdata[i];	
			}else if (background.equals("")) {
				background=inputdata[i];
			}				
		} 
		if (background.equals("")&&font.equals("")) {
			System.out.println(indata);
		}else {
			System.out.println("\u001b["+map_back.get(background)+";"+map_font.get(font)+"m" + indata + "\u001b[m"); 
		}

    	long lenmmm=0;
    	if (fileString!=null) {
    		lenmmm=(new File(fileString)).length();
    	}
    	if (fileString==null||lenmmm/1073741824.0>1.0) {
    		String pathString=System.getProperty("user.dir");
    		SimpleDateFormat dfDateFormat=new SimpleDateFormat("yyyyMMddHHmmss");
    		String nameString=dfDateFormat.format(new Date());
    		
    		File direFile=new File(pathString+"//LOG");
    		if (!direFile.exists()) {
    			direFile.mkdir();
    		}
    		
    		fileString=pathString+"//LOG"+"//"+nameString+".txt";
		}
		
		BufferedWriter outBufferedWriter=null;
		
		try {
			
			outBufferedWriter=new BufferedWriter(new OutputStreamWriter(new FileOutputStream(fileString,true)));
			outBufferedWriter.write(indata+"\r\n");
			
		} catch (Exception e) {
			System.out.println(e.toString());
		}

    	try {
			outBufferedWriter.close();
    		
		} catch (IOException e) {
			e.printStackTrace();
		}
	}
	
	public static void println_T(ConcurrentLinkedQueue<String> Mqueue,String contents){		
		//
//			lock.lock();
			long currenttime=new Date().getTime();
			System.out.println("<"+currenttime+">"+contents);
//			synchronized (Mqueue) {
				Mqueue.add("<"+currenttime+">"+contents);
//			}
			
			
			
//			lock.unlock();
		}

	
	public static class input_txt implements Runnable{
		private ConcurrentLinkedQueue<String> mqueue;
		public input_txt(){}
		public input_txt(ConcurrentLinkedQueue<String> mqueue){
			this.mqueue=mqueue;
		}
		boolean timeout=false;
		long starttime=new Date().getTime();
		long endtime=new Date().getTime();
		
		public void run(){
			while (!(mqueue.isEmpty()&&timeout)) {
				
				if (!mqueue.isEmpty()) {
					String putdata=mqueue.poll();
					long lenmmm=0;
			    	if (fileString!=null) {
			    		lenmmm=(new File(fileString)).length();
			    	}
			    	if (fileString==null||lenmmm/1073741824.0>1.0) {
			    		String pathString=System.getProperty("user.dir");
			    		SimpleDateFormat dfDateFormat=new SimpleDateFormat("yyyyMMddHHmmss");
			    		String nameString=dfDateFormat.format(new Date());
			    		
			    		File direFile=new File(pathString+"//LOG");
			    		if (!direFile.exists()) {
			    			direFile.mkdir();
			    		}
			    		
			    		fileString=pathString+"//LOG"+"//"+nameString+".txt";
					}
					
			    	starttime=new Date().getTime();
			    	
					BufferedWriter outBufferedWriter=null;
					
					try {
						
						outBufferedWriter=new BufferedWriter(new OutputStreamWriter(new FileOutputStream(fileString,true)));
						outBufferedWriter.write(putdata+"\r\n");
						
					} catch (Exception e) {
						System.out.println(e.toString());
					}

			    	try {
						outBufferedWriter.close();
			    		
					} catch (IOException e) {
						e.printStackTrace();
					}
				}
				else {
					endtime=new Date().getTime();
					if (endtime-starttime>30000) {
						timeout=true;
					}
					else {
						timeout=false;
					}
				}
				
			}
		}
	}
	
}
