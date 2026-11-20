package axml

import (
	"fmt"
	"math"
	"strconv"
)

// Res_value 的类型码，取自 AOSP ResourceTypes.h。
const (
	typeNull       = 0x00
	typeReference  = 0x01
	typeAttribute  = 0x02
	typeString     = 0x03
	typeFloat      = 0x04
	typeDimension  = 0x05
	typeFraction   = 0x06
	typeDynRef     = 0x07
	typeDynAttr    = 0x08
	typeIntDec     = 0x10
	typeIntHex     = 0x11
	typeIntBool    = 0x12
	typeColorARGB8 = 0x1c
	typeColorRGB8  = 0x1d
	typeColorARGB4 = 0x1e
	typeColorRGB4  = 0x1f
)

// resValue 是属性值的 8 字节定长表示。
type resValue struct {
	dataType uint8
	data     uint32
}

func readResValue(r *reader) resValue {
	_ = r.u16() // size：恒为 8，读出来只为推进偏移
	_ = r.u8()  // res0：保留字段
	v := resValue{}
	v.dataType = r.u8()
	v.data = r.u32()
	return v
}

// 复合值（dimension / fraction）的定点编码：低 4 位是单位，
// 接下来 2 位是基数（小数点位置），高 24 位是尾数。
var radixMults = [4]float64{
	1.0 / (1 << 8),
	1.0 / (1 << 15),
	1.0 / (1 << 23),
	1.0 / (1 << 31),
}

var dimUnits = [8]string{"px", "dip", "sp", "pt", "in", "mm", "", ""}
var fracUnits = [8]string{"%", "%p", "", "", "", "", "", ""}

func complexToFloat(data uint32) float64 {
	return float64(int32(data&0xFFFFFF00)) * radixMults[(data>>4)&3]
}

// format 把一个属性值渲染成文本。
//
// rawValue 优先：AXML 会为字符串类型同时保存「原始文本」和「解析后的值」，
// 原始文本才是源码里写的东西。只有它缺席时才去解释 data。
func (v resValue) format(p *strPool, raw uint32) string {
	if raw != 0xFFFFFFFF {
		if s := p.str(raw); s != "" {
			return s
		}
	}
	switch v.dataType {
	case typeNull:
		// data 为 0 是「未定义」、1 是「显式空」，但还原成 XML 文本时
		// 两者都只能写成空串，所以这里不做区分。
		return ""
	case typeString:
		return p.str(v.data)
	case typeReference:
		return formatRef(v.data, "@")
	case typeDynRef:
		return formatRef(v.data, "@")
	case typeAttribute, typeDynAttr:
		return formatRef(v.data, "?")
	case typeFloat:
		f := float64(math.Float32frombits(v.data))
		return strconv.FormatFloat(f, 'g', -1, 32)
	case typeDimension:
		return trimFloat(complexToFloat(v.data)) + dimUnits[v.data&7]
	case typeFraction:
		return trimFloat(complexToFloat(v.data)*100) + fracUnits[v.data&7]
	case typeIntDec:
		return strconv.FormatInt(int64(int32(v.data)), 10)
	case typeIntHex:
		return "0x" + strconv.FormatUint(uint64(v.data), 16)
	case typeIntBool:
		// 非零即真：aapt 写出来的是 0xFFFFFFFF，但别的工具链写 1。
		if v.data != 0 {
			return "true"
		}
		return "false"
	case typeColorARGB8, typeColorRGB8, typeColorARGB4, typeColorRGB4:
		return fmt.Sprintf("#%08x", v.data)
	}
	// 未知类型不猜。原样吐出类型码和数据，读的人至少知道这里有个没还原的值，
	// 而不是看到一个凭空捏造的字符串。
	return fmt.Sprintf("<0x%02x:0x%08x>", v.dataType, v.data)
}

// formatRef 渲染资源引用。
//
// 高位字节是 package id：0x01 是框架内置资源（@android:），其余是应用自己的。
// 不带 resources.arsc 的话查不到具体名字，所以只还原到 ID 这一层 ——
// 猜一个名字出来是在骗人。
func formatRef(data uint32, sigil string) string {
	if data == 0 {
		return "@null"
	}
	if data>>24 == 0x01 {
		return fmt.Sprintf("%sandroid:%08x", sigil, data)
	}
	return fmt.Sprintf("%s%08x", sigil, data)
}

// trimFloat 去掉小数末尾多余的 0，让 16.0dip 打成 16dip。
func trimFloat(f float64) string {
	return strconv.FormatFloat(f, 'g', -1, 64)
}
