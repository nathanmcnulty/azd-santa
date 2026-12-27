if(-not ('SantaStoreTransportFixture.Handler' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
namespace SantaStoreTransportFixture {
 public sealed class BodyProbe : HttpContent {
  public int Reads; public bool Disposed;
  protected override bool TryComputeLength(out long length) {length=0;return false;}
  protected override Task SerializeToStreamAsync(Stream stream,TransportContext context) {Reads++;throw new Exception("response body must not be read");}
  protected override void Dispose(bool disposing) {Disposed=true;base.Dispose(disposing);}
 }
 public sealed class Handler : HttpMessageHandler {
  public int Calls; public int Status=202; public bool Fail,Cancel; public string Uri,Method,Body,Scheme; public bool CanCancel;
  public BodyProbe Probe=new BodyProbe();
  protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken cancellation) {
   Calls++;Uri=request.RequestUri.AbsoluteUri;Method=request.Method.Method;Scheme=request.Headers.Authorization.Scheme;
   CanCancel=cancellation.CanBeCanceled;Body=await request.Content.ReadAsStringAsync(cancellation);
   if(Fail)throw new HttpRequestException("private-sentinel");
   if(Cancel)throw new OperationCanceledException(cancellation);
   var result=new HttpResponseMessage((HttpStatusCode)Status);result.Content=Probe;
   result.Headers.Location=new System.Uri("https://foreign.example/private-sentinel");return result;
  }
 }
}
'@
}
