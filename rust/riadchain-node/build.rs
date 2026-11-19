use prost_build::{Service, ServiceGenerator};

#[derive(Default)]
struct RpcGenerator {
    methods: Vec<(String, String, String, String, bool, bool)>,
}

impl ServiceGenerator for RpcGenerator {
    fn generate(&mut self, service: Service, _: &mut String) {
        for method in service.methods {
            self.methods.push((
                format!("{}{}", service.name, method.proto_name),
                format!(
                    "/{0}.{1}/{2}",
                    service.package, service.proto_name, method.proto_name
                ),
                method.input_type,
                method.output_type,
                method.client_streaming,
                method.server_streaming,
            ));
        }
    }

    fn finalize(&mut self, output: &mut String) {
        if self.methods.is_empty() {
            return;
        }
        output.push_str("\n#[derive(Clone, Debug, PartialEq)]\npub enum RpcRequest {\n");
        for (variant, _, input, _, _, _) in &self.methods {
            output.push_str(&format!("    {variant}({input}),\n"));
        }
        output.push_str("}\nimpl RpcRequest {\n    pub fn decode(path: &str, body: &[u8]) -> crate::Result<Self> {\n        Self::decode_with_budget(path, body, |_| Ok(()))\n    }\n    pub(crate) fn decode_with_budget(path: &str, body: &[u8], admit: impl FnOnce(usize) -> crate::Result<()>) -> crate::Result<Self> {\n        use prost::Message;\n        admit(crate::wire_admission::check_request(path, body)?)?;\n        match path {\n");
        for (variant, path, input, _, _, _) in &self.methods {
            output.push_str(&format!("            \"{path}\" => Ok(Self::{variant}({input}::decode(body).map_err(|error| crate::NodeError::Encoding(error.to_string()))?)),\n"));
        }
        output.push_str("            _ => Err(crate::NodeError::invalid(\"rpc.path\", \"unknown RPC method\")),\n        }\n    }\n    pub fn path(&self) -> &'static str { match self {\n");
        for (variant, path, _, _, _, _) in &self.methods {
            output.push_str(&format!("        Self::{variant}(..) => \"{path}\",\n"));
        }
        output.push_str("    }}\n    pub fn is_client_streaming(&self) -> bool { match self {\n");
        for (variant, _, _, _, client, _) in &self.methods {
            output.push_str(&format!("        Self::{variant}(..) => {client},\n"));
        }
        output.push_str("    }}\n}\n#[derive(Clone, Debug, PartialEq)]\n#[allow(clippy::large_enum_variant)]\npub enum RpcResponse {\n");
        for (variant, _, _, response, _, _) in &self.methods {
            output.push_str(&format!("    {variant}({response}),\n"));
        }
        output.push_str("}\nimpl RpcResponse {\n    pub fn encode_to_vec(&self) -> Vec<u8> {\n        use prost::Message;\n        match self {\n");
        for (variant, _, _, _, _, _) in &self.methods {
            output.push_str(&format!(
                "            Self::{variant}(message) => message.encode_to_vec(),\n"
            ));
        }
        output
            .push_str("        }\n    }\n    pub fn path(&self) -> &'static str { match self {\n");
        for (variant, path, _, _, _, _) in &self.methods {
            output.push_str(&format!("        Self::{variant}(..) => \"{path}\",\n"));
        }
        output.push_str("    }}\n    pub fn is_server_streaming(&self) -> bool { match self {\n");
        for (variant, _, _, _, _, server) in &self.methods {
            output.push_str(&format!("        Self::{variant}(..) => {server},\n"));
        }
        output.push_str("    }}\n}\n");
        self.methods.clear();
    }
}

fn main() {
    let schema = "../../proto/riadchain.proto";
    println!("cargo:rerun-if-changed={schema}");
    prost_build::Config::new()
        .protoc_executable(protoc_bin_vendored::protoc_bin_path().expect("bundled host protoc"))
        .type_attribute(".", "#[derive(serde::Serialize, serde::Deserialize)]")
        .service_generator(Box::<RpcGenerator>::default())
        .compile_protos(&[schema], &["../../proto"])
        .expect("compile Riadchain RPC protobuf schema");
}
