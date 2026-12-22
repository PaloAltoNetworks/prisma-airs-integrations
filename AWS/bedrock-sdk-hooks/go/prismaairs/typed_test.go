package prismaairs

// Builds SDK values from the Converse wire shape the vectors use. A shape the SDK's types cannot hold (a text that is
// not a string, a union with two members, a member a block does not have) reports false: such vectors run against the
// wire-shape walker only.

import (
	"encoding/base64"
	"encoding/json"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/document"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
)

type notTyped struct{}

func need(ok bool) {
	if !ok {
		panic(notTyped{})
	}
}

func obj(v any) map[string]any {
	m, ok := v.(map[string]any)
	need(ok)
	return m
}

func only(m map[string]any, allowed ...string) {
	for k := range m {
		found := false
		for _, a := range allowed {
			found = found || a == k
		}
		need(found)
	}
}

func str(v any) string {
	s, ok := v.(string)
	need(ok)
	return s
}

func optStr(m map[string]any, key string) *string {
	if v, ok := m[key]; ok {
		return aws.String(str(v))
	}
	return nil
}

func arr(v any) []any {
	l, ok := v.([]any)
	need(ok)
	return l
}

// one returns the only member of a union in the wire shape.
func one(v any) (string, any) {
	m := obj(v)
	need(len(m) == 1)
	for k, val := range m {
		return k, val
	}
	return "", nil
}

func wireUnknown(tag string, v any) *types.UnknownUnionMember {
	raw, _ := json.Marshal(v)
	return &types.UnknownUnionMember{Tag: tag, Value: raw}
}

func typedConverseInput(body map[string]any) (in *bedrockruntime.ConverseInput, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, is := r.(notTyped); !is {
				panic(r)
			}
			in, ok = nil, false
		}
	}()
	only(body, "modelId", "system", "promptVariables", "messages")
	in = &bedrockruntime.ConverseInput{ModelId: optStr(body, "modelId")}
	if s, present := body["system"]; present {
		for _, b := range arr(s) {
			in.System = append(in.System, sdkSystemBlock(b))
		}
	}
	if pv, present := body["promptVariables"]; present {
		in.PromptVariables = map[string]types.PromptVariableValues{}
		for name, v := range obj(pv) {
			k, val := one(v)
			if k == "text" {
				in.PromptVariables[name] = &types.PromptVariableValuesMemberText{Value: str(val)}
			} else {
				in.PromptVariables[name] = wireUnknown(k, val)
			}
		}
	}
	if ms, present := body["messages"]; present {
		for _, m := range arr(ms) {
			msg := obj(m)
			only(msg, "role", "content")
			typed := types.Message{Role: types.ConversationRole(str(msg["role"]))}
			for _, b := range arr(msg["content"]) {
				typed.Content = append(typed.Content, sdkBlock(b))
			}
			in.Messages = append(in.Messages, typed)
		}
	}
	return in, true
}

func sdkSystemBlock(v any) types.SystemContentBlock {
	k, val := one(v)
	switch k {
	case "text":
		return &types.SystemContentBlockMemberText{Value: str(val)}
	case "guardContent":
		return &types.SystemContentBlockMemberGuardContent{Value: sdkGuard(val)}
	case "cachePoint":
		return &types.SystemContentBlockMemberCachePoint{Value: sdkCachePoint(val)}
	}
	return wireUnknown(k, val)
}

func sdkCachePoint(v any) types.CachePointBlock {
	m := obj(v)
	only(m, "type", "ttl")
	cp := types.CachePointBlock{Type: types.CachePointType(str(m["type"]))}
	if t, ok := m["ttl"]; ok {
		cp.Ttl = types.CacheTTL(str(t))
	}
	return cp
}

func sdkGuard(v any) types.GuardrailConverseContentBlock {
	k, val := one(v)
	switch k {
	case "text":
		m := obj(val)
		only(m, "text", "qualifiers")
		tb := types.GuardrailConverseTextBlock{Text: optStr(m, "text")}
		if q, ok := m["qualifiers"]; ok {
			for _, s := range arr(q) {
				tb.Qualifiers = append(tb.Qualifiers, types.GuardrailConverseContentQualifier(str(s)))
			}
		}
		return &types.GuardrailConverseContentBlockMemberText{Value: tb}
	case "image":
		return &types.GuardrailConverseContentBlockMemberImage{Value: types.GuardrailConverseImageBlock{Format: "png",
			Source: &types.GuardrailConverseImageSourceMemberBytes{Value: []byte("x")}}}
	}
	return wireUnknown(k, val)
}

func sdkBlock(v any) types.ContentBlock {
	k, val := one(v)
	switch k {
	case "text":
		return &types.ContentBlockMemberText{Value: str(val)}
	case "toolUse":
		m := obj(val)
		only(m, "toolUseId", "name", "input")
		tu := types.ToolUseBlock{ToolUseId: optStr(m, "toolUseId"), Name: optStr(m, "name")}
		if in, ok := m["input"]; ok {
			tu.Input = document.NewLazyDocument(in)
		}
		return &types.ContentBlockMemberToolUse{Value: tu}
	case "toolResult":
		m := obj(val)
		only(m, "toolUseId", "content", "status")
		tr := types.ToolResultBlock{ToolUseId: optStr(m, "toolUseId")}
		if s, ok := m["status"]; ok {
			tr.Status = types.ToolResultStatus(str(s))
		}
		for _, item := range arr(m["content"]) {
			tr.Content = append(tr.Content, sdkToolResultItem(item))
		}
		return &types.ContentBlockMemberToolResult{Value: tr}
	case "document":
		return &types.ContentBlockMemberDocument{Value: sdkDocument(val)}
	case "searchResult":
		return &types.ContentBlockMemberSearchResult{Value: sdkSearchResult(val)}
	case "citationsContent":
		m := obj(val)
		only(m, "content", "citations")
		cc := types.CitationsContentBlock{}
		for _, item := range arr(m["content"]) {
			ik, iv := one(item)
			need(ik == "text")
			cc.Content = append(cc.Content, &types.CitationGeneratedContentMemberText{Value: str(iv)})
		}
		if cs, ok := m["citations"]; ok {
			for _, c := range arr(cs) {
				cc.Citations = append(cc.Citations, sdkCitation(c))
			}
		}
		return &types.ContentBlockMemberCitationsContent{Value: cc}
	case "reasoningContent":
		rk, rv := one(val)
		switch rk {
		case "reasoningText":
			m := obj(rv)
			only(m, "text", "signature")
			return &types.ContentBlockMemberReasoningContent{Value: &types.ReasoningContentBlockMemberReasoningText{
				Value: types.ReasoningTextBlock{Text: optStr(m, "text"), Signature: optStr(m, "signature")}}}
		case "redactedContent":
			raw, err := base64.StdEncoding.DecodeString(str(rv))
			need(err == nil)
			return &types.ContentBlockMemberReasoningContent{Value: &types.ReasoningContentBlockMemberRedactedContent{Value: raw}}
		}
		return &types.ContentBlockMemberReasoningContent{Value: wireUnknown(rk, rv)}
	case "guardContent":
		return &types.ContentBlockMemberGuardContent{Value: sdkGuard(val)}
	case "toolAddition", "toolRemoval":
		m := obj(val)
		only(m, "tool")
		t := obj(m["tool"])
		only(t, "name", "serverName", "type")
		ref := &types.ToolReference{Name: optStr(t, "name"), ServerName: optStr(t, "serverName"), Type: optStr(t, "type")}
		if k == "toolAddition" {
			return &types.ContentBlockMemberToolAddition{Value: types.ToolAdditionBlock{Tool: ref}}
		}
		return &types.ContentBlockMemberToolRemoval{Value: types.ToolRemovalBlock{Tool: ref}}
	case "cachePoint":
		return &types.ContentBlockMemberCachePoint{Value: sdkCachePoint(val)}
	case "image":
		return &types.ContentBlockMemberImage{Value: types.ImageBlock{Format: "png", Source: &types.ImageSourceMemberBytes{Value: []byte("x")}}}
	case "video":
		return &types.ContentBlockMemberVideo{Value: types.VideoBlock{Format: "mp4", Source: &types.VideoSourceMemberBytes{Value: []byte("x")}}}
	case "audio":
		return &types.ContentBlockMemberAudio{Value: types.AudioBlock{Format: "mp3", Source: &types.AudioSourceMemberBytes{Value: []byte("x")}}}
	}
	return wireUnknown(k, val)
}

func sdkToolResultItem(v any) types.ToolResultContentBlock {
	k, val := one(v)
	switch k {
	case "text":
		return &types.ToolResultContentBlockMemberText{Value: str(val)}
	case "json":
		return &types.ToolResultContentBlockMemberJson{Value: document.NewLazyDocument(val)}
	case "document":
		return &types.ToolResultContentBlockMemberDocument{Value: sdkDocument(val)}
	case "searchResult":
		return &types.ToolResultContentBlockMemberSearchResult{Value: sdkSearchResult(val)}
	case "image":
		return &types.ToolResultContentBlockMemberImage{Value: types.ImageBlock{Format: "png", Source: &types.ImageSourceMemberBytes{Value: []byte("x")}}}
	case "video":
		return &types.ToolResultContentBlockMemberVideo{Value: types.VideoBlock{Format: "mp4", Source: &types.VideoSourceMemberBytes{Value: []byte("x")}}}
	}
	return wireUnknown(k, val)
}

func sdkDocument(v any) types.DocumentBlock {
	m := obj(v)
	only(m, "format", "name", "context", "source")
	d := types.DocumentBlock{Name: optStr(m, "name"), Context: optStr(m, "context")}
	if f, ok := m["format"]; ok {
		d.Format = types.DocumentFormat(str(f))
	}
	sk, sv := one(m["source"])
	switch sk {
	case "text":
		d.Source = &types.DocumentSourceMemberText{Value: str(sv)}
	case "content":
		var items []types.DocumentContentBlock
		for _, item := range arr(sv) {
			ik, iv := one(item)
			need(ik == "text")
			items = append(items, &types.DocumentContentBlockMemberText{Value: str(iv)})
		}
		d.Source = &types.DocumentSourceMemberContent{Value: items}
	case "bytes":
		d.Source = &types.DocumentSourceMemberBytes{Value: []byte(str(sv))}
	case "s3Location":
		d.Source = &types.DocumentSourceMemberS3Location{Value: types.S3Location{Uri: aws.String("s3://b/k")}}
	default:
		d.Source = wireUnknown(sk, sv)
	}
	return d
}

func sdkSearchResult(v any) types.SearchResultBlock {
	m := obj(v)
	only(m, "source", "title", "content")
	sr := types.SearchResultBlock{Source: optStr(m, "source"), Title: optStr(m, "title")}
	for _, item := range arr(m["content"]) {
		im := obj(item)
		only(im, "text")
		sr.Content = append(sr.Content, types.SearchResultContentBlock{Text: optStr(im, "text")})
	}
	return sr
}

func sdkCitation(v any) types.Citation {
	m := obj(v)
	only(m, "title", "source", "sourceContent", "location")
	c := types.Citation{Title: optStr(m, "title"), Source: optStr(m, "source")}
	if sc, ok := m["sourceContent"]; ok {
		for _, item := range arr(sc) {
			ik, iv := one(item)
			need(ik == "text")
			c.SourceContent = append(c.SourceContent, &types.CitationSourceContentMemberText{Value: str(iv)})
		}
	}
	if loc, ok := m["location"]; ok {
		lk, lv := one(loc)
		switch lk {
		case "web":
			wm := obj(lv)
			c.Location = &types.CitationLocationMemberWeb{Value: types.WebLocation{Url: optStr(wm, "url"), Domain: optStr(wm, "domain")}}
		case "documentChar":
			c.Location = &types.CitationLocationMemberDocumentChar{Value: types.DocumentCharLocation{}}
		default:
			c.Location = wireUnknown(lk, lv)
		}
	}
	return c
}
